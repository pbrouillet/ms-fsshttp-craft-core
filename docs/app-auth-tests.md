# Testing app credentials against CellStorage

The desktop product uses an existing approved user sign-in. These separate test clients exercise a confidential client in a controlled environment. They never supply an app-only token to `DelegatedClient`, acquire a lease or change a document. Neither desktop library needs a customer app registration or contains a secret.

## Local checks

Run `python3 scripts/check.py` from the repository root. The [shared cases](../fixtures/app-auth.tsv) run in [C#](../dotnet/Craft.Fsshttp.Tests/AppProbe.cs) and [Rust](../rust/src/transport/tests/app_auth.rs). Both request a synthetic token over loopback TLS and use the library MTOM implementation for a single [ServerTime](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-fsshttp/b13abd22-99aa-41ed-bedb-1032103ecf56) subrequest. The server checks the form, resource, headers, request count and SOAP operation. Local success verifies the wire contract against the mock. The simulated app-only success response makes no claim about SharePoint Online policy.

## Optional live experiment

Microsoft documents a [certificate requirement for SharePoint Online app-only CSOM and REST](https://learn.microsoft.com/en-us/sharepoint/dev/solution-guidance/security-apponly-azuread#faq). [MS-FSSHTTP §1.5](https://learn.microsoft.com/en-us/openspecs/sharepoint_protocols/ms-fsshttp/750596b8-c711-4da5-89ae-993b01bf6eca) leaves authentication and authorization to the deployment. The following diagnostic measures whether a secret-based Entra client can obtain a SharePoint token and receive a valid ServerTime reply from a specific web. A Graph access token cannot answer that question.

Use an approved existing lab registration and a disposable document. For a selected-site experiment verify the **SharePoint application** `Sites.Selected` assignment and a separate [read grant for the test site](https://learn.microsoft.com/en-us/graph/permissions-selected-overview). The delegated scope alone cannot authorize an application. Confirm those grants independently before attributing a denial to how the application authenticated.

Only the C# test executable has a live command. It accepts four non-secret environment variables and reads one line from redirected standard input. Set these locally from trusted lab configuration. Keep the client secret in a secret manager. Do not pass it on the command line, put it into test fixtures, expose it to PR workflows or enable HTTP tracing.

| Variable | Required value |
| --- | --- |
| `CRAFT_LAB_TENANT_ID` | Specific directory GUID |
| `CRAFT_LAB_CLIENT_ID` | Approved lab application GUID |
| `CRAFT_LAB_SITE` | Canonical public-cloud web such as `https://example.sharepoint.com/sites/Lab` |
| `CRAFT_LAB_FILE` | Absolute encoded file URL beneath that web, e.g. `https://example.sharepoint.com/sites/Lab/Shared%20Documents/plan.docx` |

Build the test project first. The example uses a local password manager called `pass`. Substitute your own secret provider. The live command rejects the loopback test settings and does not run during ordinary tests.

```sh
dotnet build dotnet/Craft.Fsshttp.Tests -c Release
pass show craft/lab-client-secret | dotnet dotnet/Craft.Fsshttp.Tests/bin/Release/net8.0/Craft.Fsshttp.Tests.dll --live-server-time
```

The live probe uses a 30-second deadline, platform TLS trust, the system proxy configuration, no redirects and no cookies. Run it only on a trusted host and network. It sends a form to the tenant's v2 token endpoint on `login.microsoftonline.com` with the SharePoint origin plus `/.default` as its scope. Only a usable bearer from that response may reach the site's `/_vti_bin/cellstorage.svc` endpoint. There is no interactive fallback or automatic retry.

| Result | Interpretation |
| --- | --- |
| TokenRejected, TokenRedirect, InvalidToken | The issuer stage failed. No CellStorage request was sent. |
| Denied | The token exchange succeeded. CellStorage answered 401 or 403. The status alone cannot identify the cause. |
| UnsupportedAppOnly | CellStorage returned 401 or 403 with the specific unsupported app-only token diagnostic. |
| Redirect, HttpFailure | The endpoint redirected or returned another unexpected status. |
| ProtocolError | HTTP 200 without a valid matching ServerTime reply in the supported SOAP profile. |
| ServerTime | The endpoint returned a valid ServerTime result for this probe. This does not verify access to document contents, Join, Refresh, Exit or two-user coauthoring. |

Exit codes are 0 for a validated reply, 1 for a negative result and 2 for a configuration, runtime or network failure. Record only the outcome and HTTP status. Remove temporary credentials and grants after a lab run and verify the original assignments. The probe never provisions or removes tenant resources.
