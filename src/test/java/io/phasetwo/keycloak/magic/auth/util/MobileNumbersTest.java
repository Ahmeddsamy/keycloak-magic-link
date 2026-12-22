package io.phasetwo.keycloak.magic.auth.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import io.phasetwo.keycloak.magic.Fixtures;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class MobileNumbersTest {

  @ParameterizedTest(name = "{0} with {1} -> {2}")
  @CsvSource(
      nullValues = "null",
      value = {
        // Other countries, international form
        "'+251 91 123 4567', null, +251911234567", // Ethiopia mobile
        "'00251911234567', null, +251911234567",
        "'+977 984-1234567', null, +9779841234567", // Nepal mobile
        "'+44 7400 123456', null, +447400123456", // UK mobile
        "'+44 07400 123456', null, +447400123456", // trunk 0 kept after the code
        "'+1 201 555 0123', null, +12015550123", // US: FIXED_LINE_OR_MOBILE
        "'+965 5512 3456', null, +96555123456", // Kuwait
        "'+971 50 123 4567', null, +971501234567", // UAE
        "'‎+44 7400 123456‏', null, +447400123456", // bidi marks
        "'+٤٤٧٤٠٠١٢٣٤٥٦', null, +447400123456", // Arabic-Indic digits
        // Other countries, national form with the country selected
        "'07400 123456', GB, +447400123456",
        "'7400123456', GB, +447400123456",
        "'0911234567', ET, +251911234567",
        "'9841234567', NP, +9779841234567",
        "'050 123 4567', AE, +971501234567", // not Saudi: AE is selected
        "'447400123456', GB, +447400123456", // the selected country's code without +
        // Saudi Arabia / Egypt keep the shared rules, whatever is selected
        "'0501234567', SA, +966501234567",
        "'01012345678', EG, +201012345678",
        "'+966 50 123 4567', GB, +966501234567",
        "'966501234567', null, +966501234567",
        "'+9660501234567', null, +966501234567",
        "'+2001012345678', null, +201012345678",
        // Rejected
        "'+44 20 7123 4567', null, null", // UK landline
        "'020 7123 4567', GB, null", // UK landline, national
        "'+966 11 123 4567', null, null", // Saudi landline
        "'+20 2 2345 6789', null, null", // Cairo landline
        "'+201312345678', null, null", // EG 013 is not a mobile prefix
        "'0501234567', null, null", // national without a country
        "'07400123456', null, null",
        "'0911234567', SA, null", // Ethiopian national number with SA selected
        "'+251 11 551 1234', null, null", // Addis Ababa landline
        "'+44 7400', null, null", // too short
        "'+999 123456789', null, null", // unassigned code
        "'+800 1234 5678', null, null", // non-geographic
        "'+972 50 123 4567', null, null", // Israel: excluded region
        "'050 123 4567', IL, null",
        "'+970 59 123 4567', null, +970591234567", // Palestine stays
        "'+44abc', null, null",
        "'', null, null",
      })
  void normalizes(String input, String region, String expected) {
    assertEquals(expected, MobileNumbers.normalize(input, region));
  }

  /** Saudi/Egyptian numbers behave exactly as the shared vectors say. */
  @Test
  void sharedVectorsStillHold() {
    for (JsonNode c : Fixtures.cases("supported-mobile.json")) {
      if (c.path("note").asText().contains("unsupported country")) continue;
      String region = c.path("defaultCountry").isNull() ? null : c.path("defaultCountry").asText();
      String expected = c.path("expected").isNull() ? null : c.path("expected").asText();
      assertEquals(
          expected,
          MobileNumbers.normalize(c.path("input").asText(), region),
          c.path("note").asText());
    }
  }

  @ParameterizedTest(name = "{0} -> {1}")
  @CsvSource(
      nullValues = "null",
      value = {
        "+966501234567, SA",
        "+201012345678, EG",
        "+251911234567, ET",
        "+9779841234567, NP",
        "+447400123456, GB",
        "+12015550123, US",
        "+4407400123456, null", // not canonical
        "+442071234567, null", // landline
        "+966111234567, null",
        "+9660501234567, null",
        "447400123456, null",
        "null, null",
      })
  void regionOfNormalizedMobiles(String e164, String expected) {
    assertEquals(expected, MobileNumbers.regionOf(e164));
  }

  @Test
  void everyNormalizedNumberHasARegion() {
    for (String input : List.of("+251911234567", "0501234567", "+447400123456")) {
      String e164 = MobileNumbers.normalize(input, "SA");
      assertTrue(MobileNumbers.regionOf(e164) != null, input);
    }
  }

  @Test
  void regionsCoverTheWorld() {
    assertTrue(MobileNumbers.regions().size() > 200);
    assertTrue(MobileNumbers.regions().containsAll(List.of("SA", "EG", "ET", "NP", "GB", "US")));
    assertFalse(MobileNumbers.regions().contains("001"));
    assertFalse(MobileNumbers.regions().contains("IL"));
    assertTrue(MobileNumbers.regions().contains("PS"));
    assertEquals(244, MobileNumbers.regions().size());
    assertNull(MobileNumbers.region("IL"));
    assertNull(MobileNumbers.regionOf("+972501234567"));
    assertEquals("GB", MobileNumbers.region(" gb "));
    assertNull(MobileNumbers.region("XX"));
    assertEquals("+966", MobileNumbers.dialCode("SA"));
    assertEquals("+20", MobileNumbers.dialCode("EG"));
    assertEquals("+251", MobileNumbers.dialCode("ET"));
    assertTrue(MobileNumbers.isMainRegionOfDialCode("US"));
    assertFalse(MobileNumbers.isMainRegionOfDialCode("CA"));
    assertTrue(MobileNumbers.isMainRegionOfDialCode("GB"));
    assertFalse(MobileNumbers.isMainRegionOfDialCode("JE"));
  }

  @Test
  void countryOptionsPutSaudiArabiaAndEgyptFirstAndSortByLocalizedName() {
    List<Map<String, String>> en =
        PhoneCountries.options(List.of("ET", "EG", "AF", "SA", "XX"), Locale.ENGLISH);
    assertEquals(
        List.of("SA", "EG", "AF", "ET"), en.stream().map(o -> o.get(PhoneCountries.CODE)).toList());
    assertEquals("Saudi Arabia", en.get(0).get(PhoneCountries.NAME));
    assertEquals("+966", en.get(0).get(PhoneCountries.DIAL_CODE));
    assertEquals("Ethiopia", en.get(3).get(PhoneCountries.NAME));
    assertTrue(en.get(3).get(PhoneCountries.EXAMPLE).startsWith("09"));

    List<Map<String, String>> ar =
        PhoneCountries.options(List.of("ET", "EG", "AF", "SA"), Locale.forLanguageTag("ar"));
    assertEquals("المملكة العربية السعودية", ar.get(0).get(PhoneCountries.NAME));
    assertEquals("مصر", ar.get(1).get(PhoneCountries.NAME));
    // Arabic order: إثيوبيا (Ethiopia) before أفغانستان (Afghanistan).
    assertEquals(List.of("ET", "AF"), List.of(ar.get(2).get("code"), ar.get(3).get("code")));
  }

  @Test
  void everyRegionHasALocalizedName() {
    List<String> all = List.copyOf(MobileNumbers.regions());
    for (Map<String, String> option :
        PhoneCountries.options(all, Locale.forLanguageTag("ar"))) {
      assertFalse(
          option.get(PhoneCountries.NAME).equals(option.get(PhoneCountries.CODE)),
          option.get(PhoneCountries.CODE));
    }
  }
}
