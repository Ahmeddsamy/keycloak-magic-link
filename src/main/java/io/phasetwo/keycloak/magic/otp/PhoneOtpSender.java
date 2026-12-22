package io.phasetwo.keycloak.magic.otp;

import java.util.EnumSet;
import java.util.Set;
import lombok.extern.jbosslog.JBossLog;

/**
 * Channel policy (same as the backend's OTP service). For a number whose country may get SMS (Saudi
 * Arabia and Egypt by default): the first code goes over the primary channel (WhatsApp), every
 * resend over the resend channel (SMS), and a WhatsApp send that fails because the channel isn't
 * available, is misconfigured or the provider is unreachable (5xx, timeout, network error) falls
 * back to SMS silently, once. The page then shows the channel actually used, and the fallback
 * counts as a single send for the resend cooldown and the send caps.
 *
 * <p>Every other country is WhatsApp-only: first code and resends go by WhatsApp, and a failed
 * WhatsApp send is reported (see {@link #isWhatsappRejection}), never retried by SMS.
 */
@JBossLog
public final class PhoneOtpSender {

  /**
   * Failures where SMS may still work. UNAVAILABLE is included because Cequens answers a generic
   * HTTP 500 for a number that isn't on WhatsApp while SMS to it is accepted. INVALID_RECIPIENT is
   * excluded (SMS would fail the same), as are credit, credential and unexpected-response failures.
   */
  private static final Set<OtpProviderFailure> FALLBACK_FAILURES =
      EnumSet.of(
          OtpProviderFailure.CHANNEL_UNAVAILABLE,
          OtpProviderFailure.MISCONFIGURED,
          OtpProviderFailure.UNAVAILABLE);

  private static final int HTTP_SERVER_ERROR = 500;

  private final OtpService service;
  private final boolean whatsappReady;

  /**
   * @param whatsappReady false while no WhatsApp template is configured: WhatsApp is then replaced
   *     by SMS up front
   */
  public PhoneOtpSender(OtpService service, boolean whatsappReady) {
    this.service = service;
    this.whatsappReady = whatsappReady;
  }

  /**
   * @param smsAllowed false for a WhatsApp-only country: no SMS, not even as a fallback
   * @throws OtpProviderException the provider's failure; {@code CHANNEL_UNAVAILABLE} without a call
   *     when a WhatsApp-only number can't be served because no WhatsApp template is configured
   */
  public OtpSendResult send(
      String phone,
      OtpChannel primary,
      OtpChannel resendChannel,
      boolean smsAllowed,
      boolean isResend,
      String locale,
      int codeLength,
      int expiryMinutes)
      throws OtpProviderException {
    if (!smsAllowed) return sendWhatsappOnly(phone, locale, codeLength, expiryMinutes);
    OtpChannel channel = isResend ? resendChannel : primary;
    if (channel == OtpChannel.WHATSAPP && !whatsappReady) channel = OtpChannel.SMS;
    try {
      return service.send(new OtpSendRequest(phone, channel, locale, codeLength, expiryMinutes));
    } catch (OtpProviderException e) {
      if (channel == OtpChannel.SMS || !FALLBACK_FAILURES.contains(e.failure())) throw e;
      log.warnf(
          "ext-phone-otp: %s send rejected (%s) for %s, falling back to SMS",
          channel.configValue(), e.failure(), PhoneMasking.mask(phone));
      return service.send(
          new OtpSendRequest(phone, OtpChannel.SMS, locale, codeLength, expiryMinutes));
    }
  }

  private OtpSendResult sendWhatsappOnly(
      String phone, String locale, int codeLength, int expiryMinutes) throws OtpProviderException {
    if (!whatsappReady) {
      log.warnf(
          "ext-phone-otp: no WhatsApp template configured; %s can only get WhatsApp",
          PhoneMasking.mask(phone));
      throw new OtpProviderException(OtpProviderFailure.CHANNEL_UNAVAILABLE);
    }
    return service.send(
        new OtpSendRequest(phone, OtpChannel.WHATSAPP, locale, codeLength, expiryMinutes));
  }

  /**
   * True when a WhatsApp-only send failed because WhatsApp can't deliver to the number (or isn't
   * set up): the channel was refused or misconfigured, or Cequens answered a 5xx, which is how it
   * reports a number that isn't on WhatsApp. A timeout or network error (no HTTP status) is not
   * one: the provider is unreachable and the generic "try again" message applies.
   */
  public static boolean isWhatsappRejection(OtpProviderException e) {
    return switch (e.failure()) {
      case CHANNEL_UNAVAILABLE, MISCONFIGURED -> true;
      case UNAVAILABLE -> e.httpStatus() >= HTTP_SERVER_ERROR;
      default -> false;
    };
  }
}
