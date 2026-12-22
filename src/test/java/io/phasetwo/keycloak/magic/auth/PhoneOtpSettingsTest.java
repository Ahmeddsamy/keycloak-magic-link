package io.phasetwo.keycloak.magic.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.magic.auth.util.MobileNumbers;
import io.phasetwo.keycloak.magic.otp.OtpChannel;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.keycloak.models.AuthenticatorConfigModel;

class PhoneOtpSettingsTest {

  private static PhoneOtpSettings settings(Map<String, String> values) {
    AuthenticatorConfigModel model = new AuthenticatorConfigModel();
    model.setConfig(values);
    return PhoneOtpSettings.from(model);
  }

  @Test
  void defaultsMatchThePlan() {
    PhoneOtpSettings s = PhoneOtpSettings.from(null);
    assertEquals(4, s.codeLength());
    assertEquals(3, s.maxAttempts());
    assertEquals(3, s.maxSendsPerPhoneHour());
    assertEquals(5, s.maxSendsPerPhoneDay());
    assertEquals(OtpChannel.WHATSAPP, s.primaryChannel());
    assertEquals(OtpChannel.SMS, s.resendChannel());
    assertEquals(Set.of("SA", "EG"), s.allowedCountries());
    assertEquals(Set.of("SA", "EG"), s.smsCountries());
    assertEquals("SA", s.defaultCountry());
    assertEquals(List.of("SA", "EG"), s.allowedCountryCodes());
    assertTrue(s.onlySharedRuleCountries());
  }

  @Test
  void cooldownEscalatesAndTheLastValueRepeats() {
    PhoneOtpSettings s = PhoneOtpSettings.from(null);
    assertEquals(0, s.cooldownAfter(0));
    assertEquals(15, s.cooldownAfter(1));
    assertEquals(60, s.cooldownAfter(2));
    assertEquals(120, s.cooldownAfter(3));
    assertEquals(120, s.cooldownAfter(7));
  }

  @Test
  void ignoresUnsafeValues() {
    PhoneOtpSettings s =
        settings(
            Map.of(
                PhoneOtpSettings.CODE_LENGTH, "2",
                PhoneOtpSettings.RESEND_COOLDOWNS, "x,,",
                PhoneOtpSettings.ALLOWED_COUNTRIES, "XX, 001",
                PhoneOtpSettings.SMS_COUNTRIES, "nope",
                PhoneOtpSettings.MAX_ATTEMPTS, "-1"));
    assertEquals(4, s.codeLength());
    assertEquals(15, s.cooldownAfter(1));
    assertEquals(Set.of("SA", "EG"), s.allowedCountries());
    assertEquals(Set.of("SA", "EG"), s.smsCountries());
    assertEquals(3, s.maxAttempts());
  }

  @Test
  void defaultCountryMustBeAllowed() {
    PhoneOtpSettings s =
        settings(
            Map.of(
                PhoneOtpSettings.ALLOWED_COUNTRIES, "EG",
                PhoneOtpSettings.DEFAULT_COUNTRY, "SA"));
    assertEquals("EG", s.defaultCountry());
  }

  @Test
  void theLegacyRealmValueStillMeansOnlySaudiArabiaAndEgypt() {
    PhoneOtpSettings s = settings(Map.of(PhoneOtpSettings.ALLOWED_COUNTRIES, "EG,SA"));
    assertEquals(Set.of("SA", "EG"), s.allowedCountries());
    assertTrue(s.isAllowed("SA"));
    assertFalse(s.isAllowed("ET"));
    assertFalse(s.isAllowed(null));
    assertTrue(s.onlySharedRuleCountries());
  }

  @Test
  void aWildcardAllowsEveryCountry() {
    for (String all : List.of("*", "ALL", "all", " * ")) {
      PhoneOtpSettings s =
          settings(
              Map.of(
                  PhoneOtpSettings.ALLOWED_COUNTRIES, all,
                  PhoneOtpSettings.DEFAULT_COUNTRY, "SA"));
      assertEquals(MobileNumbers.regions(), s.allowedCountries());
      assertTrue(s.isAllowed("ET"));
      assertTrue(s.isAllowed("NP"));
      assertFalse(s.onlySharedRuleCountries());
      assertEquals("SA", s.defaultCountry());
      assertEquals(List.of("SA", "EG"), s.allowedCountryCodes().subList(0, 2));
      assertEquals(MobileNumbers.regions().size(), s.allowedCountryCodes().size());
      // SMS stays limited to the default SMS countries.
      assertEquals(Set.of("SA", "EG"), s.smsCountries());
    }
  }

  @Test
  void anExplicitListMayNameAnyCountry() {
    PhoneOtpSettings s =
        settings(Map.of(PhoneOtpSettings.ALLOWED_COUNTRIES, "sa, eg, ET, np, XX"));
    assertEquals(Set.of("SA", "EG", "ET", "NP"), s.allowedCountries());
    assertEquals(List.of("SA", "EG", "ET", "NP"), s.allowedCountryCodes());
  }

  @Test
  void onlySmsCountriesGetSmsAndResendBySms() {
    PhoneOtpSettings s =
        settings(
            Map.of(
                PhoneOtpSettings.ALLOWED_COUNTRIES, "*",
                PhoneOtpSettings.SMS_COUNTRIES, "EG,SA"));
    assertTrue(s.smsAllowed("SA"));
    assertTrue(s.smsAllowed("EG"));
    assertFalse(s.smsAllowed("ET"));
    assertFalse(s.smsAllowed(null));
    assertEquals(OtpChannel.SMS, s.resendChannelFor("SA"));
    assertEquals(OtpChannel.WHATSAPP, s.resendChannelFor("ET"));
    assertEquals(OtpChannel.WHATSAPP, s.resendChannelFor(null));
  }

  @Test
  void theDefaultCountryMayBeAnyAllowedCountry() {
    PhoneOtpSettings s =
        settings(
            Map.of(
                PhoneOtpSettings.ALLOWED_COUNTRIES, "*",
                PhoneOtpSettings.DEFAULT_COUNTRY, "et"));
    assertEquals("ET", s.defaultCountry());
  }
}
