package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.DirectGrantReviewAccount.CONFIG_REVIEW_CODE;
import static io.phasetwo.keycloak.magic.auth.DirectGrantReviewAccount.CONFIG_REVIEW_EMAILS;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DirectGrantReviewAccountTest {

  private static DirectGrantReviewAccount of(String emails, String code) {
    Map<String, String> config = new HashMap<>();
    if (emails != null) config.put(CONFIG_REVIEW_EMAILS, emails);
    if (code != null) config.put(CONFIG_REVIEW_CODE, code);
    return DirectGrantReviewAccount.from(config, 6);
  }

  @Test
  void offWithoutConfig() {
    assertFalse(DirectGrantReviewAccount.from(null, 6).enabled());
    assertFalse(of(null, null).enabled());
    assertFalse(of("", "").enabled());
  }

  @Test
  void offUnlessBothPropertiesAreSet() {
    assertFalse(of("review@example.com", null).enabled());
    assertFalse(of("review@example.com", "  ").isReviewEmail("review@example.com"));
    assertFalse(of(null, "123456").enabled());
    assertFalse(of(" , ,", "123456").enabled());
  }

  @Test
  void offWhenTheCodeIsNotSixDigits() {
    assertFalse(of("review@example.com", "12345").enabled());
    assertFalse(of("review@example.com", "1234567").enabled());
    assertFalse(of("review@example.com", "12345a").enabled());
  }

  @Test
  void matchesListedEmailsIgnoringCaseAndWhitespace() {
    DirectGrantReviewAccount review = of(" Review@Example.com ,other@example.com,, ", " 246810 ");
    assertTrue(review.enabled());
    assertTrue(review.isReviewEmail("review@example.com"));
    assertTrue(review.isReviewEmail("  REVIEW@example.COM "));
    assertTrue(review.isReviewEmail("other@example.com"));
  }

  @Test
  void exactMatchOnly() {
    DirectGrantReviewAccount review = of("review@example.com", "246810");
    assertFalse(review.isReviewEmail("someone@example.com"));
    assertFalse(review.isReviewEmail("xreview@example.com"));
    assertFalse(review.isReviewEmail("review@example.com.evil"));
    assertFalse(review.isReviewEmail(null));
  }

  @Test
  void onlyTheConfiguredCodeMatches() {
    DirectGrantReviewAccount review = of("review@example.com", "246810");
    assertTrue(review.codeMatches("246810"));
    assertFalse(review.codeMatches("246811"));
    assertFalse(review.codeMatches("24681"));
    assertFalse(review.codeMatches(null));
    assertFalse(of(null, null).codeMatches("246810"));
  }
}
