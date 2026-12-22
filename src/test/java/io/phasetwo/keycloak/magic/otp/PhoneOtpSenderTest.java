package io.phasetwo.keycloak.magic.otp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class PhoneOtpSenderTest {

  private static final String PHONE = "+966501234567";
  private static final String ETHIOPIA = "+251911234567";

  /** Fails WhatsApp and/or SMS with a configurable failure; succeeds otherwise. */
  private static final class FakeService implements OtpService {
    final List<OtpChannel> sends = new ArrayList<>();
    OtpProviderException whatsappFailure;
    OtpProviderFailure smsFailure;

    FakeService(OtpProviderFailure whatsappFailure) {
      this.whatsappFailure =
          whatsappFailure == null ? null : new OtpProviderException(whatsappFailure);
    }

    static FakeService failingWhatsapp(OtpProviderException whatsappFailure) {
      FakeService service = new FakeService(null);
      service.whatsappFailure = whatsappFailure;
      return service;
    }

    @Override
    public OtpSendResult send(OtpSendRequest request) throws OtpProviderException {
      sends.add(request.channel());
      if (request.channel() == OtpChannel.WHATSAPP && whatsappFailure != null) {
        throw whatsappFailure;
      }
      if (request.channel() == OtpChannel.SMS && smsFailure != null) {
        throw new OtpProviderException(smsFailure);
      }
      return new OtpSendResult("chk", request.channel(), null);
    }

    @Override
    public OtpCheckOutcome check(String checkCode, String code) {
      return OtpCheckOutcome.VALID;
    }
  }

  private static OtpSendResult send(FakeService service, boolean isResend)
      throws OtpProviderException {
    return new PhoneOtpSender(service, true)
        .send(PHONE, OtpChannel.WHATSAPP, OtpChannel.SMS, true, isResend, "en", 4, 5);
  }

  /** A number in a WhatsApp-only country (not an SMS country). */
  private static OtpSendResult sendWhatsappOnly(FakeService service, boolean isResend)
      throws OtpProviderException {
    return new PhoneOtpSender(service, true)
        .send(ETHIOPIA, OtpChannel.WHATSAPP, OtpChannel.SMS, false, isResend, "en", 4, 5);
  }

  @Test
  void firstCodeGoesByWhatsapp() throws Exception {
    FakeService service = new FakeService(null);
    assertEquals(OtpChannel.WHATSAPP, send(service, false).channel());
    assertEquals(List.of(OtpChannel.WHATSAPP), service.sends);
  }

  @Test
  void sendsBySmsWhileWhatsappHasNoTemplate() throws Exception {
    FakeService service = new FakeService(null);
    OtpSendResult result =
        new PhoneOtpSender(service, false)
            .send(PHONE, OtpChannel.WHATSAPP, OtpChannel.SMS, true, false, "en", 4, 5);
    assertEquals(OtpChannel.SMS, result.channel());
    assertEquals(List.of(OtpChannel.SMS), service.sends);
  }

  @Test
  void resendsGoBySms() throws Exception {
    FakeService service = new FakeService(null);
    assertEquals(OtpChannel.SMS, send(service, true).channel());
    assertEquals(List.of(OtpChannel.SMS), service.sends);
  }

  @Test
  void fallsBackToSmsWhenWhatsappIsUnavailable() throws Exception {
    FakeService service = new FakeService(OtpProviderFailure.CHANNEL_UNAVAILABLE);
    assertEquals(OtpChannel.SMS, send(service, false).channel());
    assertEquals(List.of(OtpChannel.WHATSAPP, OtpChannel.SMS), service.sends);
  }

  @Test
  void fallsBackToSmsWhenWhatsappReturnsAServerError() throws Exception {
    // Cequens answers HTTP 500 "[Request failed]" for a number that isn't on WhatsApp.
    FakeService service =
        FakeService.failingWhatsapp(
            new OtpProviderException(OtpProviderFailure.UNAVAILABLE, 500, null));
    assertEquals(OtpChannel.SMS, send(service, false).channel());
    assertEquals(List.of(OtpChannel.WHATSAPP, OtpChannel.SMS), service.sends);
  }

  @Test
  void fallsBackToSmsWhenWhatsappTimesOut() throws Exception {
    // A timeout or network error carries no HTTP status.
    FakeService service =
        FakeService.failingWhatsapp(new OtpProviderException(OtpProviderFailure.UNAVAILABLE));
    assertEquals(OtpChannel.SMS, send(service, false).channel());
    assertEquals(List.of(OtpChannel.WHATSAPP, OtpChannel.SMS), service.sends);
  }

  @Test
  void doesNotFallBackWhenSmsWouldFailTheSameOrNeedsAHuman() {
    for (OtpProviderFailure failure :
        List.of(
            OtpProviderFailure.INVALID_RECIPIENT,
            OtpProviderFailure.NO_CREDIT,
            OtpProviderFailure.PROVIDER_AUTH,
            OtpProviderFailure.UNEXPECTED_RESPONSE)) {
      FakeService service = new FakeService(failure);
      OtpProviderException e = assertThrows(OtpProviderException.class, () -> send(service, false));
      assertEquals(failure, e.failure());
      assertEquals(List.of(OtpChannel.WHATSAPP), service.sends);
    }
  }

  @Test
  void throwsTheSmsErrorWhenTheFallbackFailsToo() {
    FakeService service = new FakeService(OtpProviderFailure.UNAVAILABLE);
    service.smsFailure = OtpProviderFailure.NO_CREDIT;
    OtpProviderException e = assertThrows(OtpProviderException.class, () -> send(service, false));
    assertEquals(OtpProviderFailure.NO_CREDIT, e.failure());
    assertEquals(List.of(OtpChannel.WHATSAPP, OtpChannel.SMS), service.sends);
  }

  @Test
  void doesNotRetryWhenAnSmsSendFails() {
    for (boolean isResend : List.of(false, true)) {
      FakeService service = new FakeService(null);
      service.smsFailure = OtpProviderFailure.UNAVAILABLE;
      OtpProviderException e =
          assertThrows(
              OtpProviderException.class,
              () ->
                  new PhoneOtpSender(service, true)
                      .send(
                          PHONE,
                          isResend ? OtpChannel.WHATSAPP : OtpChannel.SMS,
                          OtpChannel.SMS,
                          true,
                          isResend,
                          "en",
                          4,
                          5));
      assertEquals(OtpProviderFailure.UNAVAILABLE, e.failure());
      assertEquals(List.of(OtpChannel.SMS), service.sends);
    }
  }

  // ---------------------------------------------------------------------------
  // WhatsApp-only countries: never SMS
  // ---------------------------------------------------------------------------

  @Test
  void whatsappOnlyCountriesGetTheFirstCodeAndEveryResendByWhatsapp() throws Exception {
    for (boolean isResend : List.of(false, true)) {
      FakeService service = new FakeService(null);
      assertEquals(OtpChannel.WHATSAPP, sendWhatsappOnly(service, isResend).channel());
      assertEquals(List.of(OtpChannel.WHATSAPP), service.sends);
    }
  }

  @Test
  void whatsappOnlyCountriesNeverFallBackToSms() {
    List<OtpProviderException> failures =
        List.of(
            new OtpProviderException(OtpProviderFailure.CHANNEL_UNAVAILABLE),
            new OtpProviderException(OtpProviderFailure.MISCONFIGURED),
            new OtpProviderException(OtpProviderFailure.UNAVAILABLE, 500, "req"),
            new OtpProviderException(OtpProviderFailure.UNAVAILABLE),
            new OtpProviderException(OtpProviderFailure.INVALID_RECIPIENT));
    for (OtpProviderException failure : failures) {
      for (boolean isResend : List.of(false, true)) {
        FakeService service = FakeService.failingWhatsapp(failure);
        OtpProviderException e =
            assertThrows(OtpProviderException.class, () -> sendWhatsappOnly(service, isResend));
        assertSame(failure, e);
        assertEquals(List.of(OtpChannel.WHATSAPP), service.sends, "no SMS abroad");
      }
    }
  }

  @Test
  void whatsappOnlyCountriesGetNothingWhileWhatsappHasNoTemplate() {
    FakeService service = new FakeService(null);
    OtpProviderException e =
        assertThrows(
            OtpProviderException.class,
            () ->
                new PhoneOtpSender(service, false)
                    .send(ETHIOPIA, OtpChannel.WHATSAPP, OtpChannel.SMS, false, false, "en", 4, 5));
    assertEquals(OtpProviderFailure.CHANNEL_UNAVAILABLE, e.failure());
    assertTrue(PhoneOtpSender.isWhatsappRejection(e));
    assertEquals(List.of(), service.sends);
  }

  @Test
  void aWhatsappRejectionIsARefusalOrAnAnsweredServerErrorNotATimeout() {
    assertTrue(
        PhoneOtpSender.isWhatsappRejection(
            new OtpProviderException(OtpProviderFailure.CHANNEL_UNAVAILABLE)));
    assertTrue(
        PhoneOtpSender.isWhatsappRejection(
            new OtpProviderException(OtpProviderFailure.MISCONFIGURED)));
    assertTrue(
        PhoneOtpSender.isWhatsappRejection(
            new OtpProviderException(OtpProviderFailure.UNAVAILABLE, 500, null)));
    assertFalse(
        PhoneOtpSender.isWhatsappRejection(
            new OtpProviderException(OtpProviderFailure.UNAVAILABLE)));
    assertFalse(
        PhoneOtpSender.isWhatsappRejection(
            new OtpProviderException(OtpProviderFailure.NO_CREDIT)));
    assertFalse(
        PhoneOtpSender.isWhatsappRejection(
            new OtpProviderException(OtpProviderFailure.INVALID_RECIPIENT)));
  }
}
