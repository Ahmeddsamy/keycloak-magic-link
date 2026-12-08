package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.magic.auth.util.PhoneSupport;
import io.phasetwo.keycloak.magic.otp.OtpCheckOutcome;
import io.phasetwo.keycloak.magic.otp.OtpSendRequest;
import io.phasetwo.keycloak.magic.otp.OtpSendResult;
import io.phasetwo.keycloak.magic.otp.OtpService;
import jakarta.ws.rs.core.MultivaluedHashMap;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * PAR-99 at the authenticator level: the phone page refuses an existing non-agent before any code
 * is sent, refusals are throttled, the code step re-checks the role, new numbers still sign up and
 * agents (role held directly or through a group / composite) sign in. Collaborators are JDK
 * proxies, like the other tests here (no mocking library).
 */
class PhoneOtpAuthenticatorFlowTest {

  private static final String AGENT_PHONE_INPUT = "0501234567";
  private static final String AGENT_PHONE = "+966501234567";
  private static final int IP_CAP_PER_HOUR = 10;

  // ---------------------------------------------------------------------------
  // Fakes
  // ---------------------------------------------------------------------------

  /** A proxy answering the named methods; anything else gets a neutral default. */
  @SuppressWarnings("unchecked")
  static <T> T fake(Class<T> type, Map<String, Function<Object[], Object>> answers) {
    return (T)
        Proxy.newProxyInstance(
            type.getClassLoader(),
            new Class<?>[] {type},
            (proxy, method, args) -> {
              Function<Object[], Object> answer = answers.get(method.getName());
              if (answer != null) return answer.apply(args == null ? new Object[0] : args);
              switch (method.getName()) {
                case "equals":
                  return proxy == args[0];
                case "hashCode":
                  return System.identityHashCode(proxy);
                case "toString":
                  return type.getSimpleName();
                default:
                  break;
              }
              Class<?> r = method.getReturnType();
              if (r == boolean.class) return false;
              if (r == int.class || r == long.class) return r == int.class ? 0 : 0L;
              if (r == Stream.class) return Stream.empty();
              if (r == Optional.class) return Optional.empty();
              if (r.isInstance(proxy)) return proxy; // fluent builders
              return null;
            });
  }

  static RoleModel role(String name) {
    return fake(RoleModel.class, Map.of("getName", a -> name, "getId", a -> "role-" + name));
  }

  /** A user: direct roles, plus roles it holds only through a group or composite. */
  final class FakeUser {
    final String id;
    final String username;
    final Long created;
    final Map<String, String> attributes = new HashMap<>();
    final Set<RoleModel> roles = new HashSet<>();
    final Set<RoleModel> rolesViaGroups = new HashSet<>();
    final UserModel model;

    FakeUser(String id, String username, Long created) {
      this.id = id;
      this.username = username;
      this.created = created;
      Map<String, Function<Object[], Object>> answers = new HashMap<>();
      answers.put("getId", a -> id);
      answers.put("getUsername", a -> username);
      answers.put("getCreatedTimestamp", a -> created);
      answers.put("isEnabled", a -> true);
      answers.put("getFirstAttribute", a -> attributes.get((String) a[0]));
      answers.put(
          "setSingleAttribute",
          a -> {
            attributes.put((String) a[0], (String) a[1]);
            return null;
          });
      // UserModel.hasRole covers groups and composites in Keycloak; the authenticator relies on it.
      answers.put("hasRole", a -> roles.contains(a[0]) || rolesViaGroups.contains(a[0]));
      answers.put(
          "grantRole",
          a -> {
            roles.add((RoleModel) a[0]);
            return null;
          });
      answers.put("getRealmRoleMappingsStream", a -> roles.stream());
      answers.put("getRoleMappingsStream", a -> roles.stream());
      this.model = fake(UserModel.class, answers);
      users.add(this);
    }

    FakeUser phone(String phone) {
      attributes.put(PhoneSupport.PHONE_NUMBER_ATTRIBUTE, phone);
      return this;
    }
  }

  final List<FakeUser> users = new ArrayList<>();
  final RoleModel agentRole = role("agent");
  final RoleModel receiverRole = role("receiver");
  final Map<String, Map<String, String>> singleUse = new HashMap<>();
  final Map<String, String> authNotes = new HashMap<>();
  final AtomicInteger sends = new AtomicInteger();

  RealmModel realm;
  KeycloakSession session;

  /** Authenticator config of the next requests (per-IP refusal caps off, as by default). */
  final Map<String, String> configValues =
      new HashMap<>(Map.of(CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, "true"));

  /** Client address of the next requests. */
  String remoteAddr = "203.0.113.7";

  /** What the last request rendered / did. */
  final class Outcome {
    String formName;
    final List<FormMessage> fieldErrors = new ArrayList<>();
    String pageError;
    boolean challenged;
    boolean succeeded;
    UserModel user;
    String eventError;
  }

  Outcome last;

  @BeforeEach
  void setUp() {
    realm =
        fake(
            RealmModel.class,
            Map.of(
                "getId", a -> "realm-id",
                "getName", a -> "parcelo",
                "getRole",
                    a ->
                        "agent".equals(a[0])
                            ? agentRole
                            : "receiver".equals(a[0]) ? receiverRole : null));

    UserProvider userProvider =
        fake(
            UserProvider.class,
            Map.of(
                "getUserByUsername",
                a ->
                    users.stream()
                        .filter(u -> u.username.equals(a[1]))
                        .map(u -> u.model)
                        .findFirst()
                        .orElse(null),
                "searchForUserByUserAttributeStream",
                a ->
                    // Unsorted on purpose (reverse creation order): the authenticator must order.
                    users.stream()
                        .filter(u -> a[2].equals(u.attributes.get((String) a[1])))
                        .sorted((x, y) -> Long.compare(y.created, x.created))
                        .map(u -> u.model),
                "addUser",
                a -> new FakeUser("new-" + users.size(), (String) a[1], 9_999L).model));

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

    KeycloakContext keycloakContext =
        fake(KeycloakContext.class, Map.of("resolveLocale", a -> Locale.ENGLISH));
    KeycloakSessionFactory factory = fake(KeycloakSessionFactory.class, Map.of());
    session =
        fake(
            KeycloakSession.class,
            Map.of(
                "users", a -> userProvider,
                "singleUseObjects", a -> store,
                "getContext", a -> keycloakContext,
                "getKeycloakSessionFactory", a -> factory));
  }

  /** Records the event outcome without Keycloak's event store / listeners. */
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

  /** The authenticator with a fake OTP provider: every send works, every code is valid. */
  final class TestAuthenticator extends PhoneOtpAuthenticator {
    @Override
    protected OtpService otpService() {
      return new OtpService() {
        @Override
        public OtpSendResult send(OtpSendRequest request) {
          sends.incrementAndGet();
          return new OtpSendResult("check-code", request.channel(), null);
        }

        @Override
        public OtpCheckOutcome check(String checkCode, String code) {
          return OtpCheckOutcome.VALID;
        }
      };
    }
  }

  final PhoneOtpAuthenticator authenticator = new TestAuthenticator();

  /** Posts the phone or code page with {@code form} and returns what happened. */
  Outcome post(Map<String, String> formValues) {
    last = new Outcome();
    MultivaluedHashMap<String, String> params = new MultivaluedHashMap<>();
    formValues.forEach(params::putSingle);
    HttpRequest request = fake(HttpRequest.class, Map.of("getDecodedFormParameters", a -> params));
    AuthenticationSessionModel authSession =
        fake(
            AuthenticationSessionModel.class,
            Map.of(
                "getAuthNote", a -> authNotes.get((String) a[0]),
                "setAuthNote",
                    a -> {
                      authNotes.put((String) a[0], (String) a[1]);
                      return null;
                    },
                "removeAuthNote",
                    a -> {
                      authNotes.remove((String) a[0]);
                      return null;
                    }));
    AuthenticatorConfigModel config = new AuthenticatorConfigModel();
    config.setConfig(configValues);
    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setId("execution-id");
    ClientConnection connection =
        fake(ClientConnection.class, Map.of("getRemoteAddr", a -> remoteAddr));
    EventBuilder events = new RecordingEvents();

    Map<String, Function<Object[], Object>> formAnswers = new HashMap<>();
    LoginFormsProvider[] form = new LoginFormsProvider[1];
    formAnswers.put(
        "addError",
        a -> {
          last.fieldErrors.add((FormMessage) a[0]);
          return form[0];
        });
    formAnswers.put(
        "setError",
        a -> {
          last.pageError = (String) a[0];
          return form[0];
        });
    formAnswers.put(
        "createForm",
        a -> {
          last.formName = (String) a[0];
          return null;
        });
    form[0] = fake(LoginFormsProvider.class, formAnswers);

    Map<String, Function<Object[], Object>> answers = new HashMap<>();
    answers.put("getAuthenticatorConfig", a -> config);
    answers.put("getHttpRequest", a -> request);
    answers.put("getAuthenticationSession", a -> authSession);
    answers.put("getSession", a -> session);
    answers.put("getRealm", a -> realm);
    answers.put("getEvent", a -> events);
    answers.put("form", a -> form[0]);
    answers.put("getExecution", a -> execution);
    answers.put("getConnection", a -> connection);
    answers.put("getUser", a -> last.user);
    answers.put(
        "setUser",
        a -> {
          last.user = (UserModel) a[0];
          return null;
        });
    answers.put(
        "challenge",
        a -> {
          last.challenged = true;
          return null;
        });
    answers.put(
        "failureChallenge",
        a -> {
          last.challenged = true;
          return null;
        });
    answers.put(
        "success",
        a -> {
          last.succeeded = true;
          return null;
        });
    authenticator.action(fake(AuthenticationFlowContext.class, answers));
    return last;
  }

  Outcome submitPhone(String input) {
    return post(Map.of(PhoneOtpAuthenticator.FORM_PARAM_PHONE, input));
  }

  Outcome submitCode() {
    return post(Map.of(PhoneOtpAuthenticator.FORM_PARAM_OTP, "1234"));
  }

  static boolean refusedAsNotAgent(Outcome o) {
    return o.fieldErrors.stream()
        .anyMatch(m -> PhoneOtpAuthenticator.MSG_NOT_AGENT.equals(m.getMessage()));
  }

  // ---------------------------------------------------------------------------
  // Tests
  // ---------------------------------------------------------------------------

  @Test
  void aReceiverIsRefusedOnThePhonePageAndNoCodeIsSent() {
    new FakeUser("receiver", "receiver@example.com", 1L).phone(AGENT_PHONE).roles.add(receiverRole);

    Outcome o = submitPhone(AGENT_PHONE_INPUT);

    assertTrue(refusedAsNotAgent(o));
    assertEquals(PhoneOtpAuthenticator.PHONE_FORM, o.formName);
    assertEquals(0, sends.get(), "no SMS/WhatsApp for a refused account");
    assertNull(authNotes.get(PhoneOtpAuthenticator.NOTE_PHONE));
    assertEquals("not_allowed", o.eventError);
  }

  @Test
  void anAgentSharingTheNumberWithAReceiverStillSignsIn() {
    // The receiver is the username match and the older account; the agent must still win.
    new FakeUser("receiver", AGENT_PHONE, 1L).phone(AGENT_PHONE).roles.add(receiverRole);
    FakeUser agent = new FakeUser("agent", "agent@example.com", 2L).phone(AGENT_PHONE);
    agent.roles.add(agentRole);

    Outcome phonePage = submitPhone(AGENT_PHONE_INPUT);
    assertFalse(refusedAsNotAgent(phonePage));
    assertEquals(1, sends.get());
    assertEquals(PhoneOtpAuthenticator.CODE_FORM, phonePage.formName);

    Outcome codePage = submitCode();
    assertTrue(codePage.succeeded);
    assertSame(agent.model, codePage.user);
  }

  @Test
  void theCodeStepRefusesAnAccountWithoutTheRole() {
    // The code went out for an unknown number; meanwhile a receiver account got that number.
    submitPhone(AGENT_PHONE_INPUT);
    assertEquals(1, sends.get());
    new FakeUser("receiver", "receiver@example.com", 1L).phone(AGENT_PHONE);

    Outcome o = submitCode();

    assertFalse(o.succeeded);
    assertNull(o.user);
    assertTrue(refusedAsNotAgent(o));
    assertNull(authNotes.get(PhoneOtpAuthenticator.NOTE_PHONE), "flow restarts on the phone page");
  }

  @Test
  void aNewNumberSignsUpAsAnAgent() {
    submitPhone(AGENT_PHONE_INPUT);
    Outcome o = submitCode();

    assertTrue(o.succeeded);
    assertNotNull(o.user);
    FakeUser created = users.get(users.size() - 1);
    assertSame(created.model, o.user);
    assertEquals(AGENT_PHONE, created.username);
    assertTrue(created.roles.contains(agentRole));
  }

  @Test
  void anAgentWithTheRoleThroughAGroupSignsIn() {
    FakeUser agent = new FakeUser("agent", "agent@example.com", 1L).phone(AGENT_PHONE);
    agent.rolesViaGroups.add(agentRole);

    assertFalse(refusedAsNotAgent(submitPhone(AGENT_PHONE_INPUT)));
    Outcome o = submitCode();

    assertTrue(o.succeeded);
    assertSame(agent.model, o.user);
  }

  @Test
  void refusalsCountAgainstTheNumbersSendCap() {
    new FakeUser("receiver", "receiver@example.com", 1L).phone(AGENT_PHONE);

    for (int i = 0; i < PhoneOtpSettings.DEFAULT_MAX_SENDS_PER_PHONE_HOUR; i++) {
      assertTrue(refusedAsNotAgent(submitPhone(AGENT_PHONE_INPUT)));
    }
    Outcome o = submitPhone(AGENT_PHONE_INPUT);

    assertFalse(refusedAsNotAgent(o));
    assertEquals(PhoneOtpAuthenticator.MSG_RATE_LIMITED, o.pageError);
    assertEquals(0, sends.get());
  }

  /** Refuses {@code count} different receiver numbers from the current address. */
  void refuseReceivers(int count) {
    for (int i = 0; i < count; i++) {
      String phone = String.format("+9665%08d", users.size());
      new FakeUser("receiver-" + users.size(), "r" + users.size() + "@example.com", (long) i)
          .phone(phone);
      assertTrue(refusedAsNotAgent(submitPhone(phone)));
    }
  }

  FakeUser agent() {
    FakeUser agent = new FakeUser("agent", "agent@example.com", 1L).phone(AGENT_PHONE);
    agent.roles.add(agentRole);
    return agent;
  }

  @Test
  void thePerIpRefusalCapIsOffByDefault() {
    PhoneOtpSettings defaults = PhoneOtpSettings.from(null);
    assertFalse(defaults.refusalIpCapEnabled());
    assertEquals(0, defaults.refusalsPerIpHour());
    assertEquals(0, defaults.refusalsPerIpDay());

    // Behind a proxy every user may share one address: many refusals must not block agents.
    refuseReceivers(IP_CAP_PER_HOUR * 4);
    agent();

    Outcome o = submitPhone(AGENT_PHONE_INPUT);

    assertNull(o.pageError);
    assertEquals(1, sends.get());
    assertTrue(singleUse.keySet().stream().noneMatch(k -> k.contains("203.0.113.7")));
  }

  @Test
  void whenConfiguredAnIpThatCollectsManyRefusalsIsSlowedDownForEveryNumber() {
    configValues.put(PhoneOtpSettings.REFUSALS_PER_IP_HOUR, String.valueOf(IP_CAP_PER_HOUR));
    refuseReceivers(IP_CAP_PER_HOUR);
    // Next probe: even a real agent's number gets the same rate-limit answer from this IP, so
    // the answer doesn't reveal whether the number belongs to a customer.
    agent();

    Outcome o = submitPhone(AGENT_PHONE_INPUT);

    assertEquals(PhoneOtpAuthenticator.MSG_RATE_LIMITED, o.pageError);
    assertEquals(0, sends.get());

    // Another address is not affected.
    remoteAddr = "198.51.100.9";
    assertNull(submitPhone(AGENT_PHONE_INPUT).pageError);
    assertEquals(1, sends.get());
  }

  @Test
  void whenConfiguredUnknownAddressesNeverShareABucket() {
    configValues.put(PhoneOtpSettings.REFUSALS_PER_IP_HOUR, "2");
    configValues.put(PhoneOtpSettings.REFUSALS_PER_IP_DAY, "2");
    remoteAddr = null;
    refuseReceivers(5);
    remoteAddr = " ";
    refuseReceivers(5);
    agent();

    Outcome o = submitPhone(AGENT_PHONE_INPUT);

    assertNull(o.pageError);
    assertEquals(1, sends.get());
  }

  @Test
  void theIpCounterKeyIsSaltedAndHashed() {
    configValues.put(PhoneOtpSettings.REFUSALS_PER_IP_HOUR, "5");
    refuseReceivers(1);
    // The number's counters + the IP's counters; none holds the address or a plain hash of it.
    String plainHash = sha256("203.0.113.7");
    assertTrue(singleUse.keySet().stream().noneMatch(k -> k.contains("203.0.113.7")));
    assertTrue(singleUse.keySet().stream().noneMatch(k -> k.contains(plainHash)));
    assertEquals(4, singleUse.size());
  }

  static String sha256(String value) {
    try {
      return java.util.HexFormat.of()
          .formatHex(
              java.security.MessageDigest.getInstance("SHA-256")
                  .digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  @Test
  void findForSignInIsDeterministic() {
    FakeUser newer = new FakeUser("b", "b@example.com", 20L).phone(AGENT_PHONE);
    FakeUser older = new FakeUser("a", "a@example.com", 10L).phone(AGENT_PHONE);

    // No role required (or nobody holds it): the oldest attribute match, whatever the store order.
    assertSame(older.model, PhoneSupport.findForSignIn(session, realm, AGENT_PHONE, null));
    assertSame(older.model, PhoneSupport.findForSignIn(session, realm, AGENT_PHONE, "agent"));

    newer.roles.add(agentRole);
    assertSame(newer.model, PhoneSupport.findForSignIn(session, realm, AGENT_PHONE, "agent"));

    // A username match that holds the role comes first.
    FakeUser byUsername = new FakeUser("c", AGENT_PHONE, 30L);
    byUsername.roles.add(agentRole);
    assertSame(byUsername.model, PhoneSupport.findForSignIn(session, realm, AGENT_PHONE, "agent"));
  }
}
