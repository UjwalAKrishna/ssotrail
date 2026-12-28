# Security Policy

## Supported versions

Only the latest release of ssotrail receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report vulnerabilities through GitHub private vulnerability reporting on this repository: go to the **Security** tab and choose **Report a vulnerability**. Include the ssotrail version, the browser and version, the steps to reproduce, and the impact you expect. Never attach an unmasked trace from a real system.

You can expect an acknowledgement within a few business days. Confirmed issues are fixed in a new release, and the advisory is published once users have had a reasonable chance to upgrade.

## Scope

These count as vulnerabilities:

- a masked export that contains a token, authorization code, signature, name identifier, attribute value or typed form value
- any network request made by the extension pages or the offline viewer
- traffic recorded while no recording is running, or from a tab that is not part of the recording
- script or markup from a trace file executing in the viewer
- a signature reported as valid although the content was changed, or was not made with the certificate that is named

ssotrail checks the XML signature of SAML responses as a diagnosis and does not verify JWT signatures, so a trace that "passes" is not proof that a login is secure. That is documented behaviour.
