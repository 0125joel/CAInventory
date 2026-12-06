SSPR is only partly readable via Graph: the enablement status, target audience, and password writeback remain largely portal-dependent. This check flags that a human needs to confirm this. SSPR and MFA registration share methods; a combined registration avoids double nudges.

**Review question:** Is self-service password reset set up as intended?

**How to read the result**
- **Investigate:** Always. The test reads nothing and asks for a manual check.

**Needs:** Nothing; no Graph, ARM or Log Analytics read and no Maester settings.

**Not proven:** Graph does not establish enablement, targeting and password writeback.

<!--- Results --->
%TestResult%
