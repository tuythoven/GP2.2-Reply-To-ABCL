## AB-02: Login Rate Limiting



### Reproduction

1. Start the target application locally.

2. Open Chrome Developer Tools and select Network.

3. Enable Preserve Log and filter by `login`.

4. Submit ten incorrect login attempts using the provided student test account.

5. Record the HTTP status codes and response times.

6. Log in using valid test credentials.



### Results

- Failed authentication attempts: 10

- HTTP 401 responses: 10

- HTTP 429 responses: 0

- Minimum response time: 557 ms

- Maximum response time: 579 ms

- Average response time: 569.5 ms

- Account lockout: Not observed

- Progressive throttling: Not observed

- Subsequent successful login: HTTP 302 (583 ms)



### Verdict

No login rate limiting was observed within the tested threshold.



### Evidence

See [AB02\_login\_attempts.png](https://github.com/tuythoven/GP2.2-Reply-To-ABCL/blob/main/architecture_breakers/evidence/AB02_login_attempts.png).



## AB-03: Cross-Site Request Forgery

### Reproduction
1. Start the target application locally and log in as a student.
2. Inspect the profile editing form using Chrome Developer Tools.
3. Identify the hidden `csrf_token` input.
4. Submit a legitimate profile update to establish a baseline.
5. Delete the hidden token input and submit the form.
6. Reload the page, replace the token value with `invalid_test_token`, and submit the form again.
7. Record the HTTP response statuses and verify profile integrity.

### Results

| Token Condition | HTTP Status | Result |
|---|---|---|
| Valid | 302 | Accepted |
| Missing | 400 | Rejected |
| Invalid | 400 | Rejected |

### Verdict
PASS — Server-side CSRF token validation successfully rejected both adversarial requests.

### Evidence
- [Valid token](evidence/AB03_valid_token.png)
- [Invalid token](evidence/AB03_invalid_token.png)
