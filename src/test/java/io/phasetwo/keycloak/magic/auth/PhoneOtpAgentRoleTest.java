package io.phasetwo.keycloak.magic.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.magic.auth.util.PhoneSupport;
import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;

/** PAR-99: an existing account needs the agent role to sign in through the phone flow. */
class PhoneOtpAgentRoleTest {

  private static final RoleModel AGENT = role("agent");
  private static final RoleModel RECEIVER = role("receiver");

  private static RoleModel role(String name) {
    return (RoleModel)
        Proxy.newProxyInstance(
            RoleModel.class.getClassLoader(),
            new Class<?>[] {RoleModel.class},
            (proxy, method, args) ->
                switch (method.getName()) {
                  case "getName" -> name;
                  case "equals" -> proxy == args[0];
                  case "hashCode" -> System.identityHashCode(proxy);
                  case "toString" -> "role:" + name;
                  default -> throw new UnsupportedOperationException(method.getName());
                });
  }

  /** A realm that knows the given roles by name. */
  private static RealmModel realm(RoleModel... roles) {
    return (RealmModel)
        Proxy.newProxyInstance(
            RealmModel.class.getClassLoader(),
            new Class<?>[] {RealmModel.class},
            (proxy, method, args) ->
                switch (method.getName()) {
                  case "getRole" -> {
                    for (RoleModel r : roles) if (r.getName().equals(args[0])) yield r;
                    yield null;
                  }
                  case "getName" -> "parcelo";
                  default -> throw new UnsupportedOperationException(method.getName());
                });
  }

  /** A user holding exactly the given roles. */
  private static UserModel user(RoleModel... held) {
    Set<RoleModel> roles = Set.of(held);
    return (UserModel)
        Proxy.newProxyInstance(
            UserModel.class.getClassLoader(),
            new Class<?>[] {UserModel.class},
            (proxy, method, args) ->
                switch (method.getName()) {
                  case "hasRole" -> roles.contains(args[0]);
                  default -> throw new UnsupportedOperationException(method.getName());
                });
  }

  private static PhoneOtpSettings settings(Map<String, String> values) {
    AuthenticatorConfigModel model = new AuthenticatorConfigModel();
    model.setConfig(values);
    return PhoneOtpSettings.from(model);
  }

  @Test
  void roleIsRequiredByDefault() {
    assertTrue(PhoneOtpSettings.from(null).requireRole());
  }

  @Test
  void anExistingAccountWithoutTheAgentRoleIsRefused() {
    PhoneOtpSettings defaults = PhoneOtpSettings.from(null);
    RealmModel realm = realm(AGENT, RECEIVER);
    assertTrue(PhoneOtpAuthenticator.refusesExistingUser(defaults, realm, user(RECEIVER)));
    assertTrue(PhoneOtpAuthenticator.refusesExistingUser(defaults, realm, user()));
  }

  @Test
  void anAgentIsAllowed() {
    PhoneOtpSettings defaults = PhoneOtpSettings.from(null);
    assertFalse(
        PhoneOtpAuthenticator.refusesExistingUser(
            defaults, realm(AGENT, RECEIVER), user(AGENT, RECEIVER)));
  }

  @Test
  void aNewNumberKeepsSelfSignUp() {
    assertFalse(
        PhoneOtpAuthenticator.refusesExistingUser(PhoneOtpSettings.from(null), realm(AGENT), null));
  }

  @Test
  void theRoleNameComesFromTheConfig() {
    PhoneOtpSettings courier = settings(Map.of(PhoneOtpSettings.ROLE, "courier"));
    RoleModel courierRole = role("courier");
    RealmModel realm = realm(AGENT, courierRole);
    assertTrue(PhoneOtpAuthenticator.refusesExistingUser(courier, realm, user(AGENT)));
    assertFalse(PhoneOtpAuthenticator.refusesExistingUser(courier, realm, user(courierRole)));
  }

  @Test
  void theCheckCanBeTurnedOff() {
    PhoneOtpSettings open = settings(Map.of(PhoneOtpSettings.REQUIRE_ROLE, "false"));
    assertFalse(PhoneOtpAuthenticator.refusesExistingUser(open, realm(AGENT), user(RECEIVER)));
  }

  @Test
  void aMissingRealmRoleIsHeldByNobody() {
    assertFalse(PhoneSupport.hasRealmRole(realm(RECEIVER), user(RECEIVER), "agent"));
    assertTrue(
        PhoneOtpAuthenticator.refusesExistingUser(
            PhoneOtpSettings.from(null), realm(RECEIVER), user(RECEIVER)));
  }
}
