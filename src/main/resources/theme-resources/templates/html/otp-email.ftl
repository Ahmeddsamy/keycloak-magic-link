<#-- Sign-in code email. Tables and inline styles only: mail apps ignore most other CSS. -->
<#-- Dark mode: mail apps recolour solid pale backgrounds to a muddy grey but turn white into a clean dark.
     So backgrounds are white, and the green tints are see-through gradients, which are left alone. -->
<#assign pageTint = "background-image:linear-gradient(rgba(55,105,72,0.06),rgba(55,105,72,0.06));">
<#assign codeTint = "background-image:linear-gradient(rgba(113,172,138,0.12),rgba(113,172,138,0.12));">
<#assign logoTile = "background-image:linear-gradient(#F3F6F4,#F3F6F4);">
<#-- Notification previews join the text of neighbouring cells; an invisible space keeps the code a separate word. -->
<#assign gap = "<span style=\"font-size:0;line-height:0;\">&nbsp;</span>">
<#assign dir = msg("otpDirection")>
<#assign align = (dir == "rtl")?then("right", "left")>
<#assign font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Tahoma,Arial,sans-serif">
<!DOCTYPE html>
<html dir="${dir}" lang="${msg("otpLang")}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <meta name="supported-color-schemes" content="light">
  <title>${msg("otpHeading")}</title>
</head>
<body style="margin:0;padding:0;background-color:#FFFFFF;${pageTint?no_esc}-webkit-text-size-adjust:100%;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;"><#if expiryMinutes??>${msg("otpExpiry", expiryMinutes)} </#if>${msg("otpNeverShare")}</div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" dir="${dir}">
    <tr><td align="center" style="padding:35px 16px 40px;">
      <table role="presentation" width="480" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:480px;">
        <tr><td align="center" style="padding-bottom:19px;">
          <table role="presentation" cellpadding="0" cellspacing="0" border="0" dir="ltr">
            <tr>
              <td style="vertical-align:middle;padding-right:7px;"><img src="https://agent.parcelo.ai/favicon-192x192.png" width="40" height="40" alt="" style="display:block;border:0;padding:5px;border-radius:10px;${logoTile?no_esc}"></td>
              <td style="vertical-align:middle;font-family:${font?no_esc};font-size:24px;font-weight:700;color:#2E503F;">Parcelo${gap?no_esc}</td>
            </tr>
          </table>
        </td></tr>
        <tr><td bgcolor="#FFFFFF" style="background-color:#FFFFFF;border:1px solid #E1E8E4;border-radius:16px;padding:36px 28px;font-family:${font?no_esc};text-align:${align};">
          <h1 style="margin:0 0 8px;font-size:24px;line-height:32px;font-weight:700;color:#181D27;">${msg("otpHeading")}</h1>
          <p style="margin:0 0 24px;font-size:16px;line-height:26px;color:#414651;">${msg("otpIntro")}</p>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
            <tr><td align="center" bgcolor="#FFFFFF" style="background-color:#FFFFFF;${codeTint?no_esc}border-radius:12px;padding:24px 8px;">
              ${gap?no_esc}<span dir="ltr" style="font-family:'SF Mono',Menlo,Consolas,'Courier New',monospace;font-size:38px;line-height:44px;font-weight:700;letter-spacing:8px;color:#2E503F;white-space:nowrap;">${code}</span>${gap?no_esc}
            </td></tr>
          </table>
          <#if expiryMinutes??>
          <p style="margin:16px 0 0;font-size:15px;line-height:24px;color:#414651;text-align:center;">${msg("otpExpiry", expiryMinutes)}</p>
          </#if>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:28px;">
            <tr><td style="border-top:1px solid #E1E8E4;padding-top:20px;font-family:${font?no_esc};font-size:14px;line-height:22px;color:#535862;text-align:${align};">
              <strong style="color:#181D27;">${msg("otpNeverShare")}</strong><br>${msg("otpIgnore")}
            </td></tr>
          </table>
        </td></tr>
        <tr><td align="center" style="padding-top:20px;font-family:${font?no_esc};font-size:13px;line-height:20px;color:#535862;">${gap?no_esc}${msg("otpFooter")}</td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>
