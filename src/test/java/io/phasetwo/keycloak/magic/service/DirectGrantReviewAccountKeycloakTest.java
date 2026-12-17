package io.phasetwo.keycloak.magic.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RequiredActionProviderRepresentation;

/**
 * Review accounts against a real Keycloak: the fixed code signs in, and wrong codes are counted by
 * the realm's brute-force protection, whose temporary lockout then refuses even the right code (the
 * per-code attempt limit is set high here so only the realm lockout can refuse it).
 */
class DirectGrantReviewAccountKeycloakTest {

  private static final String REALM = "review-account";
  private static final String CLIENT_ID = "app";
  private static final String FLOW = "Review Direct Grant";
  private static final String CODE = "246810";
  private static final String REVIEWER = "reviewer@example.com";
  private static final String LOCKED_REVIEWER = "locked-reviewer@example.com";
  private static final int FAILURE_FACTOR = 3;

  static final KeycloakContainer container =
      new KeycloakContainer(
              "quay.io/keycloak/keycloak:" + System.getProperty("keycloak-version", "26.5.0"))
          .withContextPath("/auth")
          .withProviderClassesFrom("target/classes")
          .withStartupTimeout(Duration.ofMinutes(5));

  static Keycloak admin;
  static final HttpClient http = HttpClient.newHttpClient();

  @BeforeAll
  static void start() {
    container.start();
    admin = container.getKeycloakAdminClient();

    RealmRepresentation realm = new RealmRepresentation();
    realm.setRealm(REALM);
    realm.setEnabled(true);
    realm.setBruteForceProtected(true);
    realm.setPermanentLockout(false);
    realm.setFailureFactor(FAILURE_FACTOR);
    realm.setWaitIncrementSeconds(300);
    realm.setMaxFailureWaitSeconds(900);
    realm.setMaxDeltaTimeSeconds(43200);
    realm.setQuickLoginCheckMilliSeconds(0L);
    admin.realms().create(realm);
    RealmResource r = admin.realm(REALM);

    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(CLIENT_ID);
    client.setPublicClient(true);
    client.setDirectAccessGrantsEnabled(true);
    client.setStandardFlowEnabled(false);
    r.clients().create(client).close();

    AuthenticationFlowRepresentation flow = new AuthenticationFlowRepresentation();
    flow.setAlias(FLOW);
    flow.setProviderId("basic-flow");
    flow.setTopLevel(true);
    flow.setBuiltIn(false);
    r.flows().createFlow(flow).close();
    r.flows().addExecution(FLOW, Map.of("provider", "ext-direct-grant-email-otp"));
    AuthenticationExecutionInfoRepresentation execution = r.flows().getExecutions(FLOW).get(0);
    execution.setRequirement("REQUIRED");
    r.flows().updateExecutions(FLOW, execution);

    AuthenticatorConfigRepresentation config = new AuthenticatorConfigRepresentation();
    config.setAlias("review-direct-grant-config");
    Map<String, String> values = new HashMap<>();
    values.put("ext-magic-create-nonexistent-user", "true");
    values.put("ext-direct-grant-otp-max-attempts", "50");
    values.put("ext-direct-grant-otp-review-emails", REVIEWER + "," + LOCKED_REVIEWER);
    values.put("ext-direct-grant-otp-review-code", CODE);
    config.setConfig(values);
    try (Response created = r.flows().newExecutionConfig(execution.getId(), config)) {
      assertEquals(201, created.getStatus());
    }

    // A stock realm requires first/last name, which an auto-created user lacks; not under test.
    RequiredActionProviderRepresentation verifyProfile =
        r.flows().getRequiredAction("VERIFY_PROFILE");
    verifyProfile.setEnabled(false);
    r.flows().updateRequiredAction("VERIFY_PROFILE", verifyProfile);

    RealmRepresentation update = r.toRepresentation();
    update.setDirectGrantFlow(FLOW);
    r.update(update);
  }

  @AfterAll
  static void stop() {
    container.stop();
  }

  static HttpResponse<String> token(String username, String otp) throws Exception {
    Map<String, String> form = new HashMap<>();
    form.put("grant_type", "password");
    form.put("client_id", CLIENT_ID);
    form.put("username", username);
    if (otp != null) form.put("otp", otp);
    String body =
        form.entrySet().stream()
            .map(
                e ->
                    URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8)
                        + "="
                        + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
            .collect(Collectors.joining("&"));
    HttpRequest request =
        HttpRequest.newBuilder(
                URI.create(
                    container.getAuthServerUrl()
                        + "/realms/"
                        + REALM
                        + "/protocol/openid-connect/token"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }

  static boolean bruteForceDisabled(String email) {
    RealmResource r = admin.realm(REALM);
    List<org.keycloak.representations.idm.UserRepresentation> found =
        r.users().searchByEmail(email, true);
    if (found.isEmpty()) return false;
    Object disabled =
        r.attackDetection().bruteForceUserStatus(found.get(0).getId()).get("disabled");
    return Boolean.TRUE.equals(disabled);
  }

  @Test
  void theFixedCodeSignsInWithoutAnEmail() throws Exception {
    HttpResponse<String> request = token(REVIEWER, null);
    assertEquals(401, request.statusCode());
    assertTrue(request.body().contains("otp_sent"), request.body());

    HttpResponse<String> login = token(REVIEWER, CODE);
    assertEquals(200, login.statusCode(), login.body());
    assertTrue(login.body().contains("access_token"));
  }

  @Test
  void wrongCodesTriggerTheRealmLockoutWhichRefusesTheFixedCode() throws Exception {
    assertTrue(token(LOCKED_REVIEWER, null).body().contains("otp_sent"));
    for (int i = 0; i < FAILURE_FACTOR; i++) {
      HttpResponse<String> wrong = token(LOCKED_REVIEWER, String.format("%06d", i));
      assertEquals(401, wrong.statusCode());
    }

    // Wait for Keycloak to record the failures; it can do so after the response.
    long deadline = System.currentTimeMillis() + 10_000;
    while (!bruteForceDisabled(LOCKED_REVIEWER) && System.currentTimeMillis() < deadline) {
      Thread.sleep(200);
    }
    assertTrue(bruteForceDisabled(LOCKED_REVIEWER), "realm brute force counted the failures");

    HttpResponse<String> refused = token(LOCKED_REVIEWER, CODE);
    assertEquals(401, refused.statusCode(), refused.body());
    assertTrue(refused.body().contains("invalid_grant"), refused.body());
  }
}
