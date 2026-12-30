# Dashboard

The administrator Dashboard: a React and TypeScript single-page application that the admin listener serves at `/`, on the same origin as the Admin API. Build and test steps: [dashboard/README.md](../dashboard/README.md).

## Authority

- The Dashboard holds no authority of its own.
- The Admin API authenticates administrators and checks their permissions, the session's CSRF token and the request's `Origin` and `Host` on every call. It refuses a read that the browser marks as sent by another site (`Sec-Fetch-Site`).
- The Admin API decides every change; the Dashboard shows what it returns and sends what the administrator confirms.
- Hiding an action the administrator lacks permission for is a convenience; the server still refuses it.

## Monitor

- **Overview:** the policy in force; a change on trial with its countdown, **Undo change** and **Review and keep**; temporary rules in force; traffic in a chosen window; why requests were refused; the latest refusals with the deciding check; figures per API; a timeline of policy changes.
- A new or restored installation is told how to establish its first policy.
- Every page warns at the top while the gateway is not accepting requests.
- A Getting Started guide ticks off the first steps (a policy in force, a first trial, a trial kept or undone) from what the gateway reports, and hides itself once all are done; **Hide this guide** removes it sooner; My Account shows it again.
- **Live Traffic:** every request as the gateway decides it, streamed; pause for inspection; filters for changes only (anything but reads) or refusals only; keeps the latest 1,000 requests and draws the newest 200 that match.
- **Traffic chart:** seconds the gateway no longer holds every request for are drawn as No Data, never as quiet seconds.
- **Security Log:** searches the recorded requests, in the current and earlier log files, by Ref, account, endpoint, decision and time; **Show Older** reads the next page; the results export as CSV or JSON, up to 10,000 requests. Exports and older pages follow the search on screen: while the filters differ from it, both wait for **Search**. A search keeps its times when the Time Zone setting changes, shown in the new zone. Searches and exports are recorded in the security log.
- Request outcomes read Allowed, Refused, Gateway Error (the gateway's own failure) or Outcome Unknown (the service gave no complete answer).
- **Request details:** every request row on Overview, Live Traffic and the Security Log opens the request in a side panel at the page's own address plus `?ref=`; Back closes it.
- The panel shows arrival time, method and path (with the service address and, when the endpoint rewrote it, the path sent), response, policy version and account; each check passed, the deciding check and those never reached; the full reason; the Ref to copy.
- A path longer than 256 bytes is recorded cut; request lists and the panel end it with an ellipsis and say so. Exports carry `path_truncated`.
- The **Search** box in every page header opens a full Ref the same way, opens the Security Log on an account or endpoint ID (never placed in the address), and finds a draft change ("change 12"), a temporary rule ("rule 3") or a version ("version 4"), each opened on its page.
- **APIs:** each API's endpoints, who may call them, rate limits and bodies, traffic figures, and each endpoint's request rules in words with the exact schema under More Details.

## Access

- **Blocking:** block an account instantly, unblock it, and see the accounts and roles in recent traffic. An account block applies at every endpoint that needs a sign-in; a public endpoint does not check who is calling. An address block applies at every endpoint. A block is not a policy change: undoing a change never lifts it. Until the blocked list is read, an account's status is **Not Known**.
- **Access Checker:** asks the gateway whether a role, and optionally an account, may call an endpoint, under the policy in force or a draft change, and shows the deciding check. An answer leaves the page when the gateway's status changes or can no longer be read.
- An endpoint that covers a prefix (`/x/*`) has a **Path** field, filled in with an example path. The path is sent as typed and the gateway decides: when another endpoint answers that path first, the page names it.

## Policy

- **Policy:** the Policy Designer (below). Its JSON tab copies, downloads and loads the whole document and lists the Admin API requests that a script uses to read the policy in force and to save a draft change.
- **Versions:** the policy in force and every version put in force.
  - **Roles** shows what each role may call, grouped by API, with any temporary rule that changes it and the accounts seen with it in recent requests.
  - **Endpoints** and **Service Addresses** show the policy in force as tables.
  - **Version History** opens a version with its differences from the one in force and its full document. With the permission to change policy, a version can start a draft change.
- **Advice:** settings worth a second look, and permissions that no request has used, for the policy in force or a draft change. It changes nothing.

## Deploy

- **Changes:** the guided way a change goes live.
  - A draft starts on the Policy page or from the active version; pasting or loading a whole JSON document is under **Advanced**.
  - Saving a draft change runs the gateway's own compiler over the whole document.
  - The review lists the differences member by member.
  - An impact preview replays recent requests to show which would now be decided differently. It counts apart the requests it leaves out: those whose sign-in was never checked, and those whose decision needs a host, a header or a preflight's question, which the gateway does not keep. A preflight that was refused, such as by a rate limit, counts there too.
  - The change goes on trial with a deadline and is undone by itself unless someone keeps it. The countdown follows the gateway's clock.
  - The trial's requests are counted from the second after the one it started in. When the gateway's recent traffic does not reach back to that second (a trial over an hour old, much traffic, or a gateway restart), the page names the time it counts from, and **Keep Change** asks for a review.
  - Before a trial starts, its dialog says what the change adds, changes and removes.
  - A draft that denies every request or removes a whole API is confirmed by typing "deny all" or the API's ID; a first policy by typing "deny all".
  - Past trials are listed with how each ended.
- **Temporary Rules:** allow or restrict something for a fixed lifetime, checked with the gateway before the rule is added; incident quick actions such as freezing ordering for 10 minutes.

## Administration

- **History:** every administrative transition, filtered by area, outcome and administrator, read page by page or all at once.
- **Team:** administrators and their permissions; trusted token signing keys, with a reload from the operator's settings; the running build (version, Go toolchain, every compiled-in control with its phase). Adding or disabling an administrator stays an operator command (`apiward enrol`, `apiward disable`).
- **Limits:** the gateway's built-in limits, how much of each is in use, and what happens at the limit.
- **My Account:** session details, your permissions in plain words, the gateway's address, password change.

## Common behaviour

- Changes, Temporary Rules, Blocking, Roles and APIs share one list toolbar: a **Filter** box over rows already read (sends nothing), the row count ("2 of 5 roles"; a paged list says "loaded"), and the list's main action.
- **Add a Temporary Rule** opens a step-by-step form that ends on a review and the usual confirmation.
- The sidebar starts wide with group names, the environment ("Local gateway" when served from this computer) and its address; narrowing it to icons is one click and remembered in the browser.
- Controls move briefly when their state changes; with the operating system's reduced motion, only colour and opacity change.
- A notification bar names what changed between status reads: a trial starting or ending, temporary rules added or ended, signing keys reloaded, a security log that cannot be written. It makes no requests of its own. While the gateway serves no policy or cannot read its stored one, it says nothing about rules or trials, and compares again once they are known.
- An entry in History without a **Published** time has no confirmed publication, for example a trial whose time ran out while the gateway was stopped.
- A notice stays until dismissed or another page opens; a problem stays on every page until dismissed.
- Every change is confirmed in a dialog that states its consequence.
- A change whose answer is lost is reported as an unknown outcome and never resent by itself; an explicit resend reuses its idempotency key, so the gateway applies it at most once while it keeps the first attempt's record.
- Limit: the gateway drops that record with old history. A draft save's record goes when 100 newer unused drafts exist; a block, unblock or key reload's goes after `gateway.history_keep` newer changes that published no version ([settings](settings.md)). A resend after that is treated as a new change, so the resend hint says to check History first.
- A resend with the same idempotency key gets the first answer: the outcome, the reason and, for a refusal, the field it named.
- An error answer to a change names its stored outcome when the gateway has one: `committed` is shown as "Applied, but …", `rejected` as refused. An error that names none after a resend, such as a store failure or a gateway not ready, leaves the outcome unknown.
- A draft save is matched to an earlier save by its document and the version it was based on, from either editor (the Policy page in any formatting, the Changes page by its exact text): the Changes page and the Policy page offer an earlier save of the same document with an unknown outcome only as the identical request again (the Policy page only while no save of its own waits for an answer). A save whose text the browser reads differently (a number it rounds, a repeated member) matches no Policy page document. The list of unknown outcomes names that version.
- A document whose save was answered, from either editor, counts as saved on the Policy page and the Changes page alike, in any formatting (a text the browser reads differently only by its exact text). The Changes page names the draft change that holds it and does not send it again. Once that draft change is read as withdrawn, gone or used (its trial ended), the document can be saved again.
- A result found for a change stays known until sign-out, also after it is dismissed: a later resend whose answer leaves the outcome open shows that result and is not listed again. A found result removes the resend of that request, and a refusal found for a draft save lets the same document be saved again under a new request key.
- The list keeps the time a change was first sent; a late answer to a draft save names the draft change it stored.
- An unknown answer about a document other than the one in the Changes editor leaves the form; the list at the top keeps it, and the editor offers the resend of its own document. A definite answer about a document the editor no longer holds names the earlier document and makes no claim about the document in the editor.
- Every refusal, warning and unknown outcome has a plain title, what to do next, and a collapsed **More Details** with the exact error code, HTTP status, field and IDs, each copyable; a copy the browser refuses says **Copy Failed**.
- "Refused", "Applied, but …" and "No answer from the gateway" stay distinct.

## Sign-in and storage

- Sign-in uses a password; first sign-in uses an operator-issued enrolment secret.
- The session is an HttpOnly, `Secure`, `SameSite=Strict`, host-only cookie that page scripts cannot read.
- A call answered `401` makes the Dashboard ask whether the session is still live; only a `401` to that question, or another session in the same browser, signs the page out, so a gateway briefly out of reach keeps the session. It asks again when a change is answered `403` and when the page returns to view, since a sign-in in another tab replaces the session.
- A call with no answer within 35 seconds is shown as "No answer from the gateway"; the Admin API itself ends a request after 30 seconds.
- Passwords and sign-in limits: [keys.md](keys.md#sign-in-rules).
- Browser storage holds only display choices: the appearance (`gateway.theme`), the sidebar (`gateway.sidebar`) and the time zone (`gateway.timezone`).

## Policy Designer

- Edit one draft in Canvas, Form or JSON. Boxes show roles, endpoints, APIs and service addresses; arrows show permissions and routing.
- The checks on an endpoint stay in the gateway's enforcement order, with the same names as Live Traffic.
- The Form tab offers every editing option by keyboard.
- **Templates** prepares a common change in the draft: limit sign-in attempts, read-only access for a role to an API, remove a role's access to an API, or a tighter rate limit on an endpoint. It only edits the unsaved draft and says what it changed. The sign-in template keeps a limit that is already stricter.
- **Step by Step** walks through three edits (give a role access, change a rate limit, add an endpoint), each ending on a review; **Apply to the Draft** only edits the unsaved draft.
- **Connect an API** opens in a side drawer from the Policy page, its empty canvas, the APIs page or the Getting Started guide. Steps: service address, API, endpoints, roles, rate limits and, optionally, a JSON Schema for each write endpoint's request body; the review lists what the draft gains; **Add to the Draft** only edits the unsaved draft.
- The gateway's compiler checks the result, schemas included, when the draft is saved.
- The draft stays in the signed-in page's memory across pages and ends with the session, with JSON tab text not yet applied. **Connect an API** applies that text first, and does not open while it cannot be applied.
- An API that still allows browsers a method none of its endpoints uses is an issue to fix before saving: clear the method under **Allowed Methods**.
- **Save Draft Change** asks the gateway to check and store the whole document; the change continues on the Changes page. A save with no answer remains an unknown outcome; only an explicit identical resend reuses its request key. Once History, a resend from the list or a resend from the Changes page settles it, or settles the earlier save of the same document that the draft offers, the Designer counts the draft as saved after a commit, or lets it be saved again after a refusal; later edits stay. Any committed save of the draft's document on the same version since sign-in also counts the draft as saved: one answered on the Changes page or before the draft was discarded, and one whose answer was lost or came after its page was left, even when it settles while the Policy page is closed and its outcome is dismissed. It no longer counts once a read has shown that draft change withdrawn, gone or used (its trial ended).
- The kept version (**Active** while it decides requests, **Kept** during a trial) and the one on trial are read-only. Live markers show temporary permissions, removals, rates, endpoint denial and changes on trial without rewriting the draft.
- Trace explains the selected document and sends no request; it does not apply temporary rules or decide actual access. Its first step is the blocked-address check.
- A saved draft shows "Saved as a draft change"; Save Changes is offered again only after a further edit, or once a read shows the draft change withdrawn, gone or used (its trial was undone, so it cannot go on trial again). A later failed read does not bring it back.
- The JSON tab keeps an endpoint's members that belong to compiled-in modules; the gateway checks them, and any misspelled endpoint member, when the draft is saved.
- The Policy page's JSON tab and schema editors refuse JSON nested deeper than any policy the gateway accepts.
- A new body rule starts at 4,096 bytes and an empty object, in the endpoint form and in Connect an API.
- The policy size limit shown on the Changes page and the JSON tab is the gateway's own (`limits.policy_bytes`); the Limits page lists it with the active policy's size.

## Serving

- Set the settings' `gateway.admin_ui` to the absolute path of `dist/`, or build the binary with `-tags embedui` ([development.md](development.md)).
- The gateway serves `index.html` and the flat `assets/` directory, nothing else.
- Each script and style sheet is stored only as a gzip copy (`.js.gz`, `.css.gz`), sent as is to a browser that accepts gzip and inflated for one that does not.
- A gzip copy that cannot be opened as a file is answered `404`; the plain file is served only when no copy exists.
- The page is never cached; `assets/` files are cached for a year, so each is named after its content (the build does this).
- Content policy: `default-src 'none'`; scripts, styles, images, fonts and connections from its own origin only. The build puts no script or style into the page and calls only relative Admin API paths.
- Fonts: Hanken Grotesk and Geist Mono, two files of the build, registered with the CSS Font Loading API before the page renders; SIL Open Font License 1.1 notices in `dashboard/src/fonts/`.
