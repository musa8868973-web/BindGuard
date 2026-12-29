### OWASP ZAP Triage Summary

- **Unique Alerts:** 10
- **By Status:** Confirmed (1), False Positive (0), Needs Review (9)
- **By Risk:** High (0), Medium (3), Low (1), Informational (6)

| Risk | Alert | CWE / WASC | Count | Status | Triage Note |
| --- | --- | --- | ---: | --- | --- |
| Medium | CSP: Failure to Define Directive with No Fallback | CWE-693 / WASC-15 | 5 | **Needs Review** | Requires manual request/response verification |
| Medium | CSP: script-src unsafe-inline | CWE-693 / WASC-15 | 5 | **Needs Review** | Requires manual request/response verification |
| Medium | CSP: style-src unsafe-inline | CWE-693 / WASC-15 | 5 | **Needs Review** | Requires manual request/response verification |
| Low | Server Leaks Version Information via "Server" HTTP Response Header Field | CWE-497 / WASC-13 | 5 | **Confirmed** | Reproducible baseline header/server banner finding |
| Informational | Authentication Request Identified | - | 2 | **Needs Review** | Informational signal; validate context manually |
| Informational | GET for POST | CWE-16 / WASC-20 | 2 | **Needs Review** | Informational signal; validate context manually |
| Informational | Information Disclosure - Sensitive Information in URL | CWE-598 / WASC-13 | 1 | **Needs Review** | Informational signal; validate context manually |
| Informational | Session Management Response Identified | - | 2 | **Needs Review** | Informational signal; validate context manually |
| Informational | User Agent Fuzzer | - | 5 | **Needs Review** | Informational signal; validate context manually |
| Informational | User Controllable HTML Element Attribute (Potential XSS) | CWE-20 / WASC-20 | 13 | **Needs Review** | Informational signal; validate context manually |
