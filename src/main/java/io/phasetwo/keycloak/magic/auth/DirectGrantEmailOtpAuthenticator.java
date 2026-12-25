package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP;
import static io.phasetwo.keycloak.magic.auth.util.Authenticators.is;

import io.phasetwo.keycloak.magic.MagicLink;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;

/**
 * Email OTP authenticator for the Direct Grant (Resource Owner Password Credentials) flow, enabling
 * fully native (non-browser) email OTP login for first-party mobile apps.
 *
 * <p>Protocol (two calls to the token endpoint, both with {@code grant_type=password}):
 *
 * <ol>
 *   <li>{@code username=<email>} and no {@code otp} parameter: generates a one-time code, emails it
 *       to the user (creating the user first when force-create is enabled) and responds {@code 401}
 *       with OAuth error {@code otp_sent}.
 *   <li>{@code username=<email>&otp=<code>}: validates the code and, on success, issues tokens as a
 *       normal direct grant response.
 * </ol>
 *
 * <p>Unlike the browser {@link EmailOtpAuthenticator}, the two requests share no authentication
 * session, so the code is kept in the {@link SingleUseObjectProvider} (cluster-safe, TTL-bound)
 * keyed by realm and user. Codes expire after a configurable TTL, allow a bounded number of
 * verification attempts, and resends are throttled by a configurable cooldown.
 *
 * <p>App-store review accounts ({@link DirectGrantReviewAccount}): for emails listed in {@code
 * ext-direct-grant-otp-review-emails} no email is sent, no resend cooldown applies, and only the
 * fixed {@code ext-direct-grant-otp-review-code} is accepted. Guesses are limited to {@code
 * max-attempts} per {@link #REVIEW_ATTEMPT_WINDOW_SECONDS} (atomic slots a new request cannot
 * reset), and failures count towards the realm's brute-force protection.
 */
@JBossLog
public class DirectGrantEmailOtpAuthenticator implements Authenticator {

  public static final String FORM_PARAM_USERNAME = "username";
  public static final String FORM_PARAM_OTP_CODE = "otp";

  /** OAuth error code returned after a code has been generated and emailed. */
  public static final String ERROR_OTP_SENT = "otp_sent";

  /** OAuth error code returned when no valid code exists (expired, consumed, or never sent). */
  public static final String ERROR_OTP_EXPIRED = "otp_expired";

  /** OAuth error code returned for a wrong code (attempts remaining). */
  public static final String ERROR_INVALID_OTP = "invalid_otp";

  /** OAuth error code returned when the attempt limit is exhausted (code invalidated). */
  public static final String ERROR_OTP_MAX_ATTEMPTS = "otp_max_attempts";

  static final String CONFIG_OTP_TTL_SECONDS = "ext-direct-grant-otp-ttl";
  static final String CONFIG_OTP_MAX_ATTEMPTS = "ext-direct-grant-otp-max-attempts";
  static final String CONFIG_OTP_RESEND_COOLDOWN_SECONDS = "ext-direct-grant-otp-resend-cooldown";

  static final int DEFAULT_OTP_TTL_SECONDS = 300;
  static final int DEFAULT_OTP_MAX_ATTEMPTS = 5;
  static final int DEFAULT_OTP_RESEND_COOLDOWN_SECONDS = 60;

  private static final int OTP_LENGTH = 6;

  private static final String NOTE_CODE = "code";
  private static final String NOTE_ATTEMPTS = "attempts";
  private static final String NOTE_CREATED_AT = "createdAt";

  /** Marks a pending entry as a review-account request; it holds no code. */
  private static final String NOTE_REVIEW = "review";

  /**
   * How long a used review-account attempt slot is kept. Slots are reserved atomically, one per
   * guess, and outlive the pending entry, so asking for a code again never frees them: a review
   * account gets at most {@code max-attempts} guesses per this window.
   */
  static final int REVIEW_ATTEMPT_WINDOW_SECONDS = 3600;

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    MultivaluedMap<String, String> params = context.getHttpRequest().getDecodedFormParameters();
    String email = MagicLink.trimToNull(params.getFirst(FORM_PARAM_USERNAME));

    if (email == null || !MagicLink.isValidEmail(email)) {
      context.getEvent().event(EventType.LOGIN_ERROR).error(Errors.INVALID_EMAIL);
      failure(
          context,
          AuthenticationFlowError.INVALID_USER,
          Response.Status.BAD_REQUEST,
          "invalid_request",
          "A valid email is required in the username parameter.");
      return;
    }

    EventBuilder event = context.newEvent();
    UserModel user =
        MagicLink.getOrCreate(
            context.getSession(),
            context.getRealm(),
            email,
            isForceCreate(context),
            false,
            false,
            MagicLink.registerEvent(event, EMAIL_OTP));

    if (user == null || MagicLink.trimToNull(user.getEmail()) == null) {
      // Same response as otp_sent would leak nothing, but with force-create enabled the
      // only way to get here is a non-creatable identifier — report it as invalid.
      context.getEvent().event(EventType.LOGIN_ERROR).error(Errors.USER_NOT_FOUND);
      failure(
          context,
          AuthenticationFlowError.INVALID_USER,
          Response.Status.UNAUTHORIZED,
          "invalid_grant",
          "Invalid user credentials.");
      return;
    }

    context.getEvent().user(user).event(EventType.LOGIN);

    if (!user.isEnabled()) {
      context.getEvent().error(Errors.USER_DISABLED);
      failure(
          context,
          AuthenticationFlowError.INVALID_USER,
          Response.Status.UNAUTHORIZED,
          "invalid_grant",
          "Invalid user credentials.");
      return;
    }

    String bruteForceError = AuthenticatorUtils.getDisabledByBruteForceEventError(context, user);
    if (bruteForceError != null) {
      context.getEvent().error(bruteForceError);
      failure(
          context,
          AuthenticationFlowError.INVALID_USER,
          Response.Status.UNAUTHORIZED,
          "invalid_grant",
          "Invalid user credentials.");
      return;
    }

    DirectGrantReviewAccount review = reviewAccount(context);
    boolean reviewLogin = review.isReviewEmail(user.getEmail());
    if (reviewLogin) {
      context.getEvent().detail(DirectGrantReviewAccount.EVENT_DETAIL_REVIEW_ACCOUNT, "true");
      // Lets Keycloak's realm brute-force protection count this step's failures: on a failed
      // execution AuthenticationProcessor.logFailure() looks the user up from this note (the
      // authenticated user is only set on success). The lockout is then enforced by the
      // brute-force check above on the next request.
      context
          .getAuthenticationSession()
          .setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, user.getUsername());
    }

    String otp = MagicLink.trimToNull(params.getFirst(FORM_PARAM_OTP_CODE));
    if (otp == null && reviewLogin) {
      startReviewLogin(context, user);
    } else if (otp == null) {
      sendOtp(context, user);
    } else if (reviewLogin) {
      validateReviewOtp(context, user, otp, review);
    } else {
      validateOtp(context, user, otp);
    }
  }

  /**
   * Review account: nothing is emailed and no resend cooldown applies. The pending entry only marks
   * that a code was requested; it holds no code, so clearing the config takes effect at once.
   * Attempts are counted in separate slots that a new request cannot reset.
   */
  private void startReviewLogin(AuthenticationFlowContext context, UserModel user) {
    SingleUseObjectProvider store = context.getSession().singleUseObjects();
    String key = storeKey(context.getRealm(), user);

    if (store.get(key) == null) {
      Map<String, String> notes = new HashMap<>();
      notes.put(NOTE_REVIEW, "true");
      notes.put(NOTE_CREATED_AT, Integer.toString(Time.currentTime()));
      store.put(key, otpTtlSeconds(context), notes);
    }

    log.infof("Direct grant email OTP: review account, no email sent for user %s", user.getId());
    challenge(context, ERROR_OTP_SENT, "An OTP code has been sent to your email.");
  }

  /**
   * Review account: each guess first reserves an attempt slot with {@link
   * SingleUseObjectProvider#putIfAbsent} (atomic, cluster-wide), so parallel requests cannot get
   * more than {@code max-attempts} guesses. Slots live {@link #REVIEW_ATTEMPT_WINDOW_SECONDS}
   * whatever happens to the pending entry and are freed only by a successful login.
   */
  private void validateReviewOtp(
      AuthenticationFlowContext context,
      UserModel user,
      String otp,
      DirectGrantReviewAccount review) {
    SingleUseObjectProvider store = context.getSession().singleUseObjects();
    String key = storeKey(context.getRealm(), user);

    if (store.get(key) == null) {
      context.getEvent().error(Errors.EXPIRED_CODE);
      failure(
          context,
          AuthenticationFlowError.EXPIRED_CODE,
          Response.Status.UNAUTHORIZED,
          ERROR_OTP_EXPIRED,
          "The OTP code has expired or was never requested. Request a new code.");
      return;
    }

    int maxAttempts = otpMaxAttempts(context);
    boolean reserved = false;
    for (int slot = 1; slot <= maxAttempts && !reserved; slot++) {
      reserved = store.putIfAbsent(attemptKey(key, slot), REVIEW_ATTEMPT_WINDOW_SECONDS);
    }
    if (!reserved) {
      log.warnf(
          "Direct grant email OTP: review account locked (attempts) for user %s", user.getId());
      context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
      failure(
          context,
          AuthenticationFlowError.INVALID_CREDENTIALS,
          Response.Status.UNAUTHORIZED,
          ERROR_OTP_MAX_ATTEMPTS,
          "Too many incorrect attempts. Request a new code.");
      return;
    }

    if (!review.codeMatches(otp)) {
      context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
      failure(
          context,
          AuthenticationFlowError.INVALID_CREDENTIALS,
          Response.Status.UNAUTHORIZED,
          ERROR_INVALID_OTP,
          "Invalid OTP code.");
      return;
    }

    store.remove(key);
    for (int slot = 1; slot <= maxAttempts; slot++) {
      store.remove(attemptKey(key, slot));
    }
    log.infof("Direct grant email OTP: review account login for user %s", user.getId());
    user.setEmailVerified(true);
    context.setUser(user);
    context.success();
  }

  private static String attemptKey(String key, int slot) {
    return key + ".review-attempt." + slot;
  }

  private void sendOtp(AuthenticationFlowContext context, UserModel user) {
    SingleUseObjectProvider store = context.getSession().singleUseObjects();
    String key = storeKey(context.getRealm(), user);

    Map<String, String> existing = store.get(key);
    // A leftover review-account entry (email since removed from the list) sent no email.
    if (existing != null
        && !existing.containsKey(NOTE_REVIEW)
        && withinResendCooldown(context, existing)) {
      log.debugf("OTP resend throttled for user %s", user.getId());
      challenge(
          context,
          ERROR_OTP_SENT,
          "A code was recently sent to your email. Wait before requesting another.");
      return;
    }

    String code = SecretGenerator.getInstance().randomString(OTP_LENGTH, SecretGenerator.DIGITS);

    Map<String, String> notes = new HashMap<>();
    notes.put(NOTE_CODE, code);
    notes.put(NOTE_ATTEMPTS, "0");
    notes.put(NOTE_CREATED_AT, Integer.toString(Time.currentTime()));

    if (existing != null) {
      store.remove(key);
    }
    store.put(key, otpTtlSeconds(context), notes);

    boolean sent = sendOtpEmail(context, user, code);
    if (!sent) {
      store.remove(key);
      log.errorf("Failed to send OTP email for user %s", user.getId());
      context.getEvent().error(Errors.EMAIL_SEND_FAILED);
      failure(
          context,
          AuthenticationFlowError.INTERNAL_ERROR,
          Response.Status.INTERNAL_SERVER_ERROR,
          "server_error",
          "Failed to send the OTP email.");
      return;
    }

    log.debugf("Sent direct grant OTP code to email for user %s", user.getId());
    challenge(context, ERROR_OTP_SENT, "An OTP code has been sent to your email.");
  }

  /** Emails the code; overridable in tests. */
  protected boolean sendOtpEmail(AuthenticationFlowContext context, UserModel user, String code) {
    return MagicLink.sendOtpEmail(
        context.getSession(), user, code, (long) otpTtlSeconds(context));
  }

  private void validateOtp(AuthenticationFlowContext context, UserModel user, String otp) {
    SingleUseObjectProvider store = context.getSession().singleUseObjects();
    String key = storeKey(context.getRealm(), user);

    Map<String, String> notes = store.get(key);
    if (notes == null) {
      context.getEvent().error(Errors.EXPIRED_CODE);
      failure(
          context,
          AuthenticationFlowError.EXPIRED_CODE,
          Response.Status.UNAUTHORIZED,
          ERROR_OTP_EXPIRED,
          "The OTP code has expired or was never requested. Request a new code.");
      return;
    }

    int attempts = Integer.parseInt(notes.getOrDefault(NOTE_ATTEMPTS, "0"));
    if (attempts >= otpMaxAttempts(context)) {
      store.remove(key);
      context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
      failure(
          context,
          AuthenticationFlowError.INVALID_CREDENTIALS,
          Response.Status.UNAUTHORIZED,
          ERROR_OTP_MAX_ATTEMPTS,
          "Too many incorrect attempts. Request a new code.");
      return;
    }

    String expected = notes.get(NOTE_CODE);
    boolean valid =
        expected != null
            && MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8), otp.getBytes(StandardCharsets.UTF_8));

    if (!valid) {
      // Re-put with the remaining lifetime instead of replace(): replace()
      // does not guarantee the original per-entry TTL is preserved across
      // store implementations, which could leave a code valid indefinitely.
      int createdAt = Integer.parseInt(notes.getOrDefault(NOTE_CREATED_AT, "0"));
      long remaining = Math.max(1, otpTtlSeconds(context) - (Time.currentTime() - createdAt));
      Map<String, String> updated = new HashMap<>(notes);
      updated.put(NOTE_ATTEMPTS, Integer.toString(attempts + 1));
      store.remove(key);
      store.put(key, remaining, updated);

      context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
      failure(
          context,
          AuthenticationFlowError.INVALID_CREDENTIALS,
          Response.Status.UNAUTHORIZED,
          ERROR_INVALID_OTP,
          "Invalid OTP code.");
      return;
    }

    store.remove(key);
    user.setEmailVerified(true);
    context.setUser(user);
    context.success();
  }

  private void challenge(AuthenticationFlowContext context, String error, String description) {
    context.challenge(errorResponse(Response.Status.UNAUTHORIZED, error, description));
  }

  private void failure(
      AuthenticationFlowContext context,
      AuthenticationFlowError flowError,
      Response.Status status,
      String error,
      String description) {
    context.failure(flowError, errorResponse(status, error, description));
  }

  private Response errorResponse(Response.Status status, String error, String description) {
    return Response.status(status)
        .entity(new OAuth2ErrorRepresentation(error, description))
        .type(MediaType.APPLICATION_JSON_TYPE)
        .build();
  }

  private String storeKey(RealmModel realm, UserModel user) {
    return "direct-grant-email-otp." + realm.getId() + "." + user.getId();
  }

  private boolean withinResendCooldown(
      AuthenticationFlowContext context, Map<String, String> notes) {
    int createdAt = Integer.parseInt(notes.getOrDefault(NOTE_CREATED_AT, "0"));
    return Time.currentTime() - createdAt < otpResendCooldownSeconds(context);
  }

  private DirectGrantReviewAccount reviewAccount(AuthenticationFlowContext context) {
    AuthenticatorConfigModel config = context.getAuthenticatorConfig();
    return DirectGrantReviewAccount.from(config == null ? null : config.getConfig(), OTP_LENGTH);
  }

  private boolean isForceCreate(AuthenticationFlowContext context) {
    return is(context, CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, false);
  }

  private int otpTtlSeconds(AuthenticationFlowContext context) {
    return configInt(context, CONFIG_OTP_TTL_SECONDS, DEFAULT_OTP_TTL_SECONDS);
  }

  private int otpMaxAttempts(AuthenticationFlowContext context) {
    return configInt(context, CONFIG_OTP_MAX_ATTEMPTS, DEFAULT_OTP_MAX_ATTEMPTS);
  }

  private int otpResendCooldownSeconds(AuthenticationFlowContext context) {
    return configInt(
        context, CONFIG_OTP_RESEND_COOLDOWN_SECONDS, DEFAULT_OTP_RESEND_COOLDOWN_SECONDS);
  }

  private int configInt(AuthenticationFlowContext context, String name, int defaultValue) {
    AuthenticatorConfigModel config = context.getAuthenticatorConfig();
    if (config == null || config.getConfig() == null) {
      return defaultValue;
    }
    String value = MagicLink.trimToNull(config.getConfig().get(name));
    if (value == null) {
      return defaultValue;
    }
    try {
      return Integer.parseInt(value);
    } catch (NumberFormatException e) {
      log.warnf("Invalid integer for config %s: %s — using default %d", name, value, defaultValue);
      return defaultValue;
    }
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    // Direct grant flows are single-request; all work happens in authenticate().
  }

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return true;
  }

  @Override
  public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

  @Override
  public void close() {}
}
