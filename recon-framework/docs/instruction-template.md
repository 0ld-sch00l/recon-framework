# Engagement Instructions — Template
# Copy this file and fill in details for each engagement.
# Pass with: rf-scan --target http://x.x.x.x --instruction-file ./this-file.md

## Target
- Application: [App name / description]
- Environment: [Production / Staging / HTB box name]
- Technology stack (if known): [e.g. Laravel, MySQL, nginx]

## Scope
### In scope
- [List allowed domains/IPs/paths]

### Out of scope — DO NOT TEST
- /logout
- /admin/delete
- /payment
- [any destructive endpoints]

## Authentication
- Test credentials: [username] / [password]
- Admin account (if available): [username] / [password]
- Note: Do NOT use real customer accounts

## Focus Areas
- [Specific endpoints or functionality to prioritize]
- [Any known previous vulnerabilities to retest]
- [Business logic areas of concern]

## Constraints
- Max rate: [X] requests per second
- Test window: [any time restrictions]
- [Any other constraints]

## Notes
- [Anything else the AI should know about this target]
