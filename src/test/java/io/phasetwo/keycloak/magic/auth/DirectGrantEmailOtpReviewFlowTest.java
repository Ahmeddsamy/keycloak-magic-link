package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.PhoneOtpAuthenticatorFlowTest.fake;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.Response;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.events.EventBuilder;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * App-store review accounts in the direct grant email OTP step: listed emails get no email and
 * accept only the fixed code, with a bounded number of guesses that a new request cannot reset;
 * everyone else is unchanged. Collaborators are JDK proxies (no mocking library), like the phone
 * OTP tests.
 */
class DirectGrantEmailOtpReviewFlowTest {

  private static final String REVIEW_EMAIL = "review@example.com";
  private static final String REVIEW_CODE = "246810";
  private static final String OTHER_EMAIL = "someone@example.com";

  final Map<String, UserModel> users = new ConcurrentHashMap<>();
  final Map<String, Map<String, String>> singleUse = new ConcurrentHashMap<>();
  final List<String> emailedCodes = new CopyOnWriteArrayList<>();
  final Map<String, String> configValues = new ConcurrentHashMap<>();

  /** Realm brute-force protection: on, and whether the user is currently locked out. */
  volatile boolean bruteForceLocked;

  RealmModel realm;
  KeycloakSession session;
  BruteForceProtector protector;

  static final class Outcome {
    String oauthError;
    boolean succeeded;
    boolean failed;
    String eventError;
    final Map<String, String> eventDetails = new HashMap<>();
    final Map<String, String> authNotes = new HashMap<>();
  }

  final class TestAuthenticator extends DirectGrantEmailOtpAuthenticator {
    @Override
    protected boolean sendOtpEmail(AuthenticationFlowContext context, UserModel user, String code) {
      emailedCodes.add(code);
      return true;
    }
  }

  final DirectGrantEmailOtpAuthenticator authenticator = new TestAuthenticator();

  UserModel newUser(String username) {
    Map<String, Object> state = new ConcurrentHashMap<>();
    state.put("email", username);
    Map<String, Function<Object[], Object>> answers = new HashMap<>();
    answers.put("getId", a -> "id-" + username);
    answers.put("getUsername", a -> username);
    answers.put("getEmail", a -> state.get("email"));
    answers.put("isEnabled", a -> true);
    answers.put("setEmail", a -> state.put("email", a[0]));
    UserModel user = fake(UserModel.class, answers);
    users.put(username, user);
    return user;
  }

  @BeforeEach
  void setUp() {
    realm =
        fake(
            RealmModel.class,
            Map.of(
                "getId", a -> "realm-id",
                "getName", a -> "parcelo",
                "isBruteForceProtected", a -> true));
    protector =
        fake(
            BruteForceProtector.class,
            Map.of(
                "isTemporarilyDisabled", a -> bruteForceLocked,
                "isPermanentlyLockedOut", a -> false));
    UserProvider userProvider =
        fake(
            UserProvider.class,
            Map.of(
                "getUserByUsername", a -> users.get((String) a[1]),
                "addUser", a -> newUser((String) a[1])));
    SingleUseObjectProvider store =
        fake(
            SingleUseObjectProvider.class,
            Map.of(
                "get", a -> singleUse.get((String) a[0]),
                "remove", a -> singleUse.remove((String) a[0]),
                "contains", a -> singleUse.containsKey((String) a[0]),
                "putIfAbsent", a -> singleUse.putIfAbsent((String) a[0], Map.of()) == null,
                "put",
                    a -> {
                      @SuppressWarnings("unchecked")
                      Map<String, String> notes = (Map<String, String>) a[2];
                      singleUse.put((String) a[0], new HashMap<>(notes));
                      return null;
                    }));
    KeycloakSessionFactory factory = fake(KeycloakSessionFactory.class, Map.of());
    session =
        fake(
            KeycloakSession.class,
            Map.of(
                "users", a -> userProvider,
                "singleUseObjects", a -> store,
                "getKeycloakSessionFactory", a -> factory));

    configValues.put(CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, "true");
    configValues.put(DirectGrantReviewAccount.CONFIG_REVIEW_EMAILS, " Review@Example.com, x@y.z ");
    configValues.put(DirectGrantReviewAccount.CONFIG_REVIEW_CODE, REVIEW_CODE);
  }

  final class RecordingEvents extends EventBuilder {
    final Outcome outcome;

    RecordingEvents(Outcome outcome) {
      super(realm, session);
      this.outcome = outcome;
    }

    @Override
    public EventBuilder user(UserModel user) {
      return this;
    }

    @Override
    public EventBuilder detail(String key, String value) {
      outcome.eventDetails.put(key, value);
      return this;
    }

    @Override
    public EventBuilder event(org.keycloak.events.EventType type) {
      return this;
    }

    @Override
    public void error(String error) {
      outcome.eventError = error;
    }

    @Override
    public void success() {}
  }

  /** One token-endpoint request; each has its own authentication session, as in Keycloak. */
  Outcome token(String username, String otp) {
    Outcome outcome = new Outcome();
    MultivaluedHashMap<String, String> params = new MultivaluedHashMap<>();
    params.putSingle(DirectGrantEmailOtpAuthenticator.FORM_PARAM_USERNAME, username);
    if (otp != null) params.putSingle(DirectGrantEmailOtpAuthenticator.FORM_PARAM_OTP_CODE, otp);
    HttpRequest request = fake(HttpRequest.class, Map.of("getDecodedFormParameters", a -> params));
    AuthenticatorConfigModel config = new AuthenticatorConfigModel();
    config.setConfig(new HashMap<>(configValues));
    EventBuilder events = new RecordingEvents(outcome);
    AuthenticationSessionModel authSession =
        fake(
            AuthenticationSessionModel.class,
            Map.of(
                "getAuthNote", a -> outcome.authNotes.get((String) a[0]),
                "setAuthNote",
                    a -> {
                      outcome.authNotes.put((String) a[0], (String) a[1]);
                      return null;
                    }));

    Map<String, Function<Object[], Object>> answers = new HashMap<>();
    answers.put("getAuthenticatorConfig", a -> config);
    answers.put("getHttpRequest", a -> request);
    answers.put("getSession", a -> session);
    answers.put("getRealm", a -> realm);
    answers.put("getEvent", a -> events);
    answers.put("newEvent", a -> events);
    answers.put("getAuthenticationSession", a -> authSession);
    answers.put("getProtector", a -> protector);
    answers.put("setUser", a -> null);
    answers.put(
        "challenge",
        a -> {
          outcome.oauthError = error((Response) a[0]);
          return null;
        });
    answers.put(
        "failure",
        a -> {
          outcome.failed = true;
          outcome.oauthError = error((Response) a[1]);
          return null;
        });
    answers.put(
        "success",
        a -> {
          outcome.succeeded = true;
          return null;
        });
    authenticator.authenticate(fake(AuthenticationFlowContext.class, answers));
    return outcome;
  }

  static String error(Response response) {
    return ((OAuth2ErrorRepresentation) response.getEntity()).getError();
  }

  // ---------------------------------------------------------------------------
  // Listed vs unlisted, config
  // ---------------------------------------------------------------------------

  @Test
  void listedEmailGetsNoEmailAndSignsInWithTheFixedCode() {
    Outcome request = token(REVIEW_EMAIL, null);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_OTP_SENT, request.oauthError);
    assertTrue(emailedCodes.isEmpty(), "no email for a review account");
    assertEquals(
        "true", request.eventDetails.get(DirectGrantReviewAccount.EVENT_DETAIL_REVIEW_ACCOUNT));
    assertNotNull(users.get(REVIEW_EMAIL), "account created like any force-created user");

    Outcome login = token(REVIEW_EMAIL, REVIEW_CODE);
    assertTrue(login.succeeded);
    assertEquals(
        "true", login.eventDetails.get(DirectGrantReviewAccount.EVENT_DETAIL_REVIEW_ACCOUNT));
    assertTrue(singleUse.isEmpty(), "pending entry and attempt slots cleared");
  }

  @Test
  void listedEmailMatchesIgnoringCaseAndWhitespace() {
    assertEquals(
        DirectGrantEmailOtpAuthenticator.ERROR_OTP_SENT,
        token(" REVIEW@example.com ", null).oauthError);
    assertTrue(emailedCodes.isEmpty());
    assertTrue(token(" REVIEW@example.com ", REVIEW_CODE).succeeded);
  }

  @Test
  void repeatedRequestsAreNotThrottledAndSendNothing() {
    token(REVIEW_EMAIL, null);
    Outcome again = token(REVIEW_EMAIL, null);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_OTP_SENT, again.oauthError);
    assertTrue(emailedCodes.isEmpty());
  }

  @Test
  void thePendingEntryHoldsNoCode() {
    token(REVIEW_EMAIL, null);
    assertFalse(singleUse.isEmpty());
    singleUse.values().forEach(notes -> assertFalse(notes.containsValue(REVIEW_CODE)));
  }

  @Test
  void clearingTheConfigTakesEffectForAPendingRequest() {
    token(REVIEW_EMAIL, null);
    configValues.remove(DirectGrantReviewAccount.CONFIG_REVIEW_CODE);
    Outcome o = token(REVIEW_EMAIL, REVIEW_CODE);
    assertFalse(o.succeeded);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_INVALID_OTP, o.oauthError);
  }

  @Test
  void theFixedCodeNeedsARequestFirst() {
    Outcome o = token(REVIEW_EMAIL, REVIEW_CODE);
    assertFalse(o.succeeded);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_OTP_EXPIRED, o.oauthError);
  }

  @Test
  void unlistedEmailIsEmailedARandomCodeAndTheFixedCodeIsRejected() {
    Outcome request = token(OTHER_EMAIL, null);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_OTP_SENT, request.oauthError);
    assertEquals(1, emailedCodes.size());
    assertNull(request.eventDetails.get(DirectGrantReviewAccount.EVENT_DETAIL_REVIEW_ACCOUNT));
    assertNull(request.authNotes.get(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME));

    String sent = emailedCodes.get(0);
    if (!sent.equals(REVIEW_CODE)) {
      assertEquals(
          DirectGrantEmailOtpAuthenticator.ERROR_INVALID_OTP,
          token(OTHER_EMAIL, REVIEW_CODE).oauthError);
    }
    assertTrue(token(OTHER_EMAIL, sent).succeeded);
  }

  @Test
  void emptyConfigMeansOffAndTheListedEmailIsEmailedAsUsual() {
    configValues.put(DirectGrantReviewAccount.CONFIG_REVIEW_CODE, "");
    Outcome request = token(REVIEW_EMAIL, null);
    assertEquals(1, emailedCodes.size());
    assertNull(request.eventDetails.get(DirectGrantReviewAccount.EVENT_DETAIL_REVIEW_ACCOUNT));
    String sent = emailedCodes.get(0);
    if (!sent.equals(REVIEW_CODE)) {
      assertFalse(token(REVIEW_EMAIL, REVIEW_CODE).succeeded);
    }
    assertTrue(token(REVIEW_EMAIL, sent).succeeded);
  }

  @Test
  void listedEmailStillNeedsAnAccountWhenForceCreateIsOff() {
    configValues.put(CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, "false");
    Outcome o = token(REVIEW_EMAIL, null);
    assertTrue(o.failed);
    assertEquals("invalid_grant", o.oauthError);
    assertTrue(singleUse.isEmpty());
  }

  // ---------------------------------------------------------------------------
  // Brute force
  // ---------------------------------------------------------------------------

  @Test
  void wrongCodesCountTowardsTheAttemptLimit() {
    configValues.put(DirectGrantEmailOtpAuthenticator.CONFIG_OTP_MAX_ATTEMPTS, "2");
    token(REVIEW_EMAIL, null);

    assertEquals(
        DirectGrantEmailOtpAuthenticator.ERROR_INVALID_OTP,
        token(REVIEW_EMAIL, "000000").oauthError);
    token(REVIEW_EMAIL, null); // asking again must not reset the count
    assertEquals(
        DirectGrantEmailOtpAuthenticator.ERROR_INVALID_OTP,
        token(REVIEW_EMAIL, "111111").oauthError);
    Outcome locked = token(REVIEW_EMAIL, REVIEW_CODE);
    assertFalse(locked.succeeded);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_OTP_MAX_ATTEMPTS, locked.oauthError);
  }

  @Test
  void afterMaxAttemptsANewRequestDoesNotUnlock() {
    configValues.put(DirectGrantEmailOtpAuthenticator.CONFIG_OTP_MAX_ATTEMPTS, "2");
    token(REVIEW_EMAIL, null);
    token(REVIEW_EMAIL, "000000");
    token(REVIEW_EMAIL, "111111");
    assertEquals(
        DirectGrantEmailOtpAuthenticator.ERROR_OTP_MAX_ATTEMPTS,
        token(REVIEW_EMAIL, "222222").oauthError);

    // The pending entry going away (expiry / new request) must not free the attempt slots.
    singleUse.keySet().removeIf(k -> !k.contains(".review-attempt."));
    assertEquals(
        DirectGrantEmailOtpAuthenticator.ERROR_OTP_SENT, token(REVIEW_EMAIL, null).oauthError);
    Outcome stillLocked = token(REVIEW_EMAIL, REVIEW_CODE);
    assertFalse(stillLocked.succeeded);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_OTP_MAX_ATTEMPTS, stillLocked.oauthError);
  }

  @Test
  void parallelGuessesGetAtMostMaxAttempts() throws Exception {
    int maxAttempts = 3;
    int threads = 32;
    configValues.put(
        DirectGrantEmailOtpAuthenticator.CONFIG_OTP_MAX_ATTEMPTS, Integer.toString(maxAttempts));
    token(REVIEW_EMAIL, null);

    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch start = new CountDownLatch(1);
    List<Future<Outcome>> results = new ArrayList<>();
    for (int i = 0; i < threads; i++) {
      String guess = String.format("%06d", i);
      results.add(
          pool.submit(
              () -> {
                start.await();
                return token(REVIEW_EMAIL, guess);
              }));
    }
    start.countDown();
    int evaluated = 0;
    for (Future<Outcome> result : results) {
      if (DirectGrantEmailOtpAuthenticator.ERROR_INVALID_OTP.equals(result.get().oauthError)) {
        evaluated++;
      }
    }
    pool.shutdown();
    assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
    assertEquals(maxAttempts, evaluated, "only max-attempts guesses are ever compared");
    assertFalse(token(REVIEW_EMAIL, REVIEW_CODE).succeeded);
  }

  @Test
  void reviewFailuresNameTheUserForRealmBruteForceProtection() {
    Outcome request = token(REVIEW_EMAIL, null);
    assertEquals(
        REVIEW_EMAIL, request.authNotes.get(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME));
    Outcome wrong = token(REVIEW_EMAIL, "000000");
    assertTrue(wrong.failed);
    assertEquals(
        REVIEW_EMAIL, wrong.authNotes.get(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME));
  }

  @Test
  void aRealmBruteForceLockoutRefusesEvenTheFixedCode() {
    token(REVIEW_EMAIL, null);
    bruteForceLocked = true;
    Outcome o = token(REVIEW_EMAIL, REVIEW_CODE);
    assertFalse(o.succeeded);
    assertEquals("invalid_grant", o.oauthError);
  }
}
