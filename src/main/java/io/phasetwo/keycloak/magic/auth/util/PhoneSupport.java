package io.phasetwo.keycloak.magic.auth.util;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;

/**
 * Phone identity for the {@code ext-phone-otp} authenticator. A phone-only agent has {@code
 * username} = E.164; agents migrated from email keep their username and are found by the {@code
 * phoneNumber} attribute (set by the backfill script). The {@code phoneNumber} attribute feeds the
 * {@code phone_number} token claim through the agent client's {@code phone} scope.
 */
@JBossLog
public final class PhoneSupport {

  public static final String PHONE_NUMBER_ATTRIBUTE = "phoneNumber";
  public static final String PHONE_NUMBER_VERIFIED_ATTRIBUTE = "phoneNumberVerified";

  private PhoneSupport() {}

  /** Finds a user whose username or {@code phoneNumber} attribute equals {@code phone}. */
  public static UserModel findByPhone(KeycloakSession session, RealmModel realm, String phone) {
    return findForSignIn(session, realm, phone, null);
  }

  /**
   * The account that signs in with {@code phone}. Candidates in a fixed order: the username match,
   * then {@code phoneNumber} attribute matches by creation time (then id). With {@code
   * requiredRole} set, the first candidate holding that realm role wins, so a receiver who shares
   * the number with an agent never shadows the agent; when none holds it, the first candidate is
   * returned (and is refused by the caller). {@code null} when no account has the number.
   */
  public static UserModel findForSignIn(
      KeycloakSession session, RealmModel realm, String phone, String requiredRole) {
    List<UserModel> candidates = candidates(session, realm, phone);
    if (candidates.isEmpty()) return null;
    if (requiredRole != null && !requiredRole.isBlank()) {
      RoleModel role = realmRole(realm, requiredRole);
      if (role != null) {
        for (UserModel candidate : candidates) {
          if (candidate.hasRole(role)) return candidate;
        }
      }
    }
    return candidates.get(0);
  }

  private static List<UserModel> candidates(
      KeycloakSession session, RealmModel realm, String phone) {
    List<UserModel> result = new ArrayList<>();
    UserModel byUsername = session.users().getUserByUsername(realm, phone);
    if (byUsername != null) result.add(byUsername);
    session
        .users()
        .searchForUserByUserAttributeStream(realm, PHONE_NUMBER_ATTRIBUTE, phone)
        .filter(u -> byUsername == null || !u.getId().equals(byUsername.getId()))
        .sorted(
            Comparator.comparing(
                    UserModel::getCreatedTimestamp,
                    Comparator.nullsLast(Comparator.<Long>naturalOrder()))
                .thenComparing(UserModel::getId, Comparator.nullsLast(Comparator.naturalOrder())))
        .forEach(result::add);
    return result;
  }

  /**
   * Creates a user for a verified phone (username = phone) with {@code roleName}. Only called after
   * the code passed, so unverified numbers never create accounts.
   */
  public static UserModel create(
      KeycloakSession session, RealmModel realm, String phone, String roleName) {
    UserModel user = session.users().addUser(realm, phone);
    user.setEnabled(true);
    user.setSingleAttribute(PHONE_NUMBER_ATTRIBUTE, phone);
    if (roleName != null && !roleName.isBlank()) {
      RoleModel role = realm.getRole(roleName);
      if (role != null) {
        user.grantRole(role);
      } else {
        log.warnf(
            "ext-phone-otp: role '%s' not found in realm '%s'; user created without it",
            roleName, realm.getName());
      }
    }
    return user;
  }

  /**
   * True when {@code user} holds the realm role {@code roleName} (directly, through a composite or
   * a group). A role that doesn't exist in the realm is held by nobody.
   */
  public static boolean hasRealmRole(RealmModel realm, UserModel user, String roleName) {
    if (user == null || roleName == null || roleName.isBlank()) return false;
    RoleModel role = realmRole(realm, roleName);
    return role != null && user.hasRole(role);
  }

  private static RoleModel realmRole(RealmModel realm, String roleName) {
    RoleModel role = realm.getRole(roleName);
    if (role == null) {
      log.warnf(
          "ext-phone-otp: role '%s' not found in realm '%s'; existing users are refused",
          roleName, realm.getName());
    }
    return role;
  }

  /** Marks the phone verified (and sets it if the account had none). */
  public static void markVerified(UserModel user, String phone) {
    if (user.getFirstAttribute(PHONE_NUMBER_ATTRIBUTE) == null) {
      user.setSingleAttribute(PHONE_NUMBER_ATTRIBUTE, phone);
    }
    user.setSingleAttribute(PHONE_NUMBER_VERIFIED_ATTRIBUTE, "true");
  }
}
