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
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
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

/**
 * App-store review accounts in the direct grant email OTP step: listed emails get no email and
 * accept only the fixed code, with the normal attempt limit; everyone else is unchanged.
 * Collaborators are JDK proxies (no mocking library), like the phone OTP tests.
 */
class DirectGrantEmailOtpReviewFlowTest {

  private static final String REVIEW_EMAIL = "review@example.com";
  private static final String REVIEW_CODE = "246810";
  private static final String OTHER_EMAIL = "someone@example.com";

  final Map<String, UserModel> users = new HashMap<>();
  final Map<String, Map<String, String>> singleUse = new HashMap<>();
  final List<String> emailedCodes = new ArrayList<>();
  final Map<String, String> configValues = new HashMap<>();

  RealmModel realm;
  KeycloakSession session;

  final class Outcome {
    String oauthError;
    boolean succeeded;
    boolean failed;
    String eventError;
    final Map<String, String> eventDetails = new HashMap<>();
  }

  Outcome last;

  final class TestAuthenticator extends DirectGrantEmailOtpAuthenticator {
    @Override
    protected boolean sendOtpEmail(AuthenticationFlowContext context, UserModel user, String code) {
      emailedCodes.add(code);
      return true;
    }
  }

  final DirectGrantEmailOtpAuthenticator authenticator = new TestAuthenticator();

  UserModel newUser(String username) {
    Map<String, Object> state = new HashMap<>();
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
    realm = fake(RealmModel.class, Map.of("getId", a -> "realm-id", "getName", a -> "parcelo"));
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
    RecordingEvents() {
      super(realm, session);
    }

    @Override
    public EventBuilder user(UserModel user) {
      return this;
    }

    @Override
    public EventBuilder detail(String key, String value) {
      last.eventDetails.put(key, value);
      return this;
    }

    @Override
    public EventBuilder event(org.keycloak.events.EventType type) {
      return this;
    }

    @Override
    public void error(String error) {
      last.eventError = error;
    }

    @Override
    public void success() {}
  }

  Outcome token(String username, String otp) {
    last = new Outcome();
    MultivaluedHashMap<String, String> params = new MultivaluedHashMap<>();
    params.putSingle(DirectGrantEmailOtpAuthenticator.FORM_PARAM_USERNAME, username);
    if (otp != null) params.putSingle(DirectGrantEmailOtpAuthenticator.FORM_PARAM_OTP_CODE, otp);
    HttpRequest request = fake(HttpRequest.class, Map.of("getDecodedFormParameters", a -> params));
    AuthenticatorConfigModel config = new AuthenticatorConfigModel();
    config.setConfig(configValues);
    EventBuilder events = new RecordingEvents();

    Map<String, Function<Object[], Object>> answers = new HashMap<>();
    answers.put("getAuthenticatorConfig", a -> config);
    answers.put("getHttpRequest", a -> request);
    answers.put("getSession", a -> session);
    answers.put("getRealm", a -> realm);
    answers.put("getEvent", a -> events);
    answers.put("newEvent", a -> events);
    answers.put("setUser", a -> null);
    answers.put(
        "challenge",
        a -> {
          last.oauthError = error((Response) a[0]);
          return null;
        });
    answers.put(
        "failure",
        a -> {
          last.failed = true;
          last.oauthError = error((Response) a[1]);
          return null;
        });
    answers.put(
        "success",
        a -> {
          last.succeeded = true;
          return null;
        });
    authenticator.authenticate(fake(AuthenticationFlowContext.class, answers));
    return last;
  }

  static String error(Response response) {
    return ((OAuth2ErrorRepresentation) response.getEntity()).getError();
  }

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
    assertTrue(singleUse.isEmpty(), "code consumed");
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
  void wrongCodesCountTowardsTheAttemptLimit() {
    configValues.put(DirectGrantEmailOtpAuthenticator.CONFIG_OTP_MAX_ATTEMPTS, "2");
    token(REVIEW_EMAIL, null);

    assertEquals(
        DirectGrantEmailOtpAuthenticator.ERROR_INVALID_OTP,
        token(REVIEW_EMAIL, "000000").oauthError);
    // Requesting again must not reset the attempt count.
    token(REVIEW_EMAIL, null);
    assertEquals(
        DirectGrantEmailOtpAuthenticator.ERROR_INVALID_OTP,
        token(REVIEW_EMAIL, "111111").oauthError);
    Outcome locked = token(REVIEW_EMAIL, REVIEW_CODE);
    assertFalse(locked.succeeded);
    assertEquals(DirectGrantEmailOtpAuthenticator.ERROR_OTP_MAX_ATTEMPTS, locked.oauthError);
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
}
