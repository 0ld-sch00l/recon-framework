# HTB Engagement Instructions — Example

## Target
- Platform: HackTheBox
- Box name: [Box name here]
- Difficulty: [Easy / Medium / Hard]
- OS: [Linux / Windows]

## Scope
### In scope
- 10.129.x.x (the assigned machine IP)
- All ports and services running on the machine

### Out of scope
- Other machines on the 10.129.0.0/16 range
- HTB infrastructure

## Authentication
- No credentials initially (black-box)
- If credentials are found during scan, use them for authenticated testing

## Focus Areas
- Web application on port 80/443/8080
- Any login portals found — test for SQLi, default creds, auth bypass
- API endpoints — test for IDOR, mass assignment
- Check for LFI/RFI if file upload or include functionality found
- Look for version disclosures that map to known CVEs

## Notes
- This is a CTF environment — the goal is to find flags (user.txt, root.txt)
- Focus on RCE, privilege escalation paths, and sensitive file disclosure
- Document every finding with the exact payload — needed for writeup
