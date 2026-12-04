# OWASP Application Security Reference

Source: OWASP Top 10 project and OWASP Cheat Sheet Series (https://owasp.org/www-project-top-ten/).

- Treat logs and retrieved documents as untrusted input. Validate data at boundaries and encode output for the destination context.
- Broken access control includes missing or incorrectly applied authorization checks. Verify object ownership and role permissions on every server-side operation.
- Identification and authentication failures include weak authentication, missing protections against automated attacks, and unsafe session handling.
- Security logging and monitoring failures reduce the ability to detect and investigate incidents. Record useful security events while excluding passwords, session tokens, API keys, and unnecessary sensitive data.
- For a suspected web application incident, preserve relevant request, identity, application, and infrastructure logs before changes; correlate timestamps and request identifiers.
