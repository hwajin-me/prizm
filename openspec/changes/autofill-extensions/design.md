# Safari extension security and implementation status

Safari uses a separate sandboxed MV3 extension with activeTab, scripting,
nativeMessaging and webNavigation, plus optional HTTP/HTTPS host permissions for
explicitly selected card frames. No remote code, browser dependencies,
web-accessible resources, page message bridge or background fill is used.
The popup requests summaries after a click and renders textContent. A second click
selects one ID; injection targets the chosen frame and rechecks its effective origin.
Inline confirmations cover cross-origin card frames and HTTP identity/card exposure.
Login fills require HTTPS except literal loopback hosts.

## Threat model

- Page scripts can observe values after insertion: filling intentionally discloses
  that chosen item's fields to the page. No full vault or summaries reach pages.
  Hidden, disabled and readonly fields are skipped; no values are logged.
- Malicious iframe: no allFrames injection. Default top frame only. Frame
  selection obtains origin from Safari APIs, displays it for each fill and binds
  the native authorization and injection to that exact frame/document.
- Spoofed message: JSON schema, version/action/kind allowlists, size limits and
  canonical origin validation reject malformed input. Native request origin fields
  are claims from extension code, not proof from Safari. Do not add page listeners.
  Navigation between popup lookup and injection fails the in-frame origin check.
- Locked state: always returns locked. OfflineCredentialVault requires a master
  password or interactive biometric authentication, and has a separate 60-second
  session. This background handler has neither credential-provider UI nor an
  authenticated session. Opening VaultPass does NOT unlock the handler. No decrypted
  cache, key persistence or background Keychain prompts were introduced.
- Re-prompt items and deleted entries are excluded by the projection policy.
  Login projections require existing conservative URI matching.

## Integration status

The connected native handler uses the authenticated app's decrypted vault through
SafariAppBridge. The app must already be running and unlocked. No vault key or
independent extension unlock is shared; lock/account transitions block responses
and invalidate one-use grants. Signed installation validation remains required.

The target inherits LocalConfig, is embedded in VaultPass, and uses the shared App
Group. It needs its OWN provisioning profile for us.myong.vaultpass.safari.
release.sh accepts SAFARI_PROFILE; dev-install.sh accepts VAULTPASS_SAFARI_PROFILE.
Signed activation, Safari/manual/VoiceOver tests and security review are pending.

## Verification

- Unsigned requested macOS scheme test run: 732 passed, 0 failures (728 baseline
  plus 4 Safari tests). A subsequent run reported one unrelated collection-test
  runner early exit; all four Safari tests still passed. The final exact-command
  rerun passed 732/732 with zero failures.
- App embeds VaultPassSafariExtension.appex with Contents/Resources/manifest.json (MV3).
- plutil project/extension plists, bash script syntax and git diff whitespace pass;
  no duplicate project object IDs. No signed activation or Safari UI run performed.
- Build cleanup dry-run found recent outputs only; no removal, 0 bytes freed.

### Authenticated on-demand Safari bridge (2026-12-16)
Decision before implementation: use a Unix-domain stream socket in the shared
App Group container; never write decrypted values, keys or responses there.
SDK `sys/un.h` exposes LOCAL_PEERTOKEN (0x006); Security SecCode.h exposes
kSecGuestAttributeAudit and SecCodeCopyGuestWithAttributes. Authenticate BOTH
ends using the kernel audit token and a requirement anchored to Apple generic,
the running binary's signing team and the exact expected bundle identifier.
Unsigned/ad-hoc identities without a team fail closed. PID-only authentication,
shared defaults, shared vault keys and plaintext mailbox files are rejected.
NSXPCConnection's public header does not expose an audit token; raw XPC could
use SecCodeCreateWithXPCMessage but requires a more complex service lifecycle.
The installed application.sb lines 314–343 explicitly allow network-bind and
network-outbound at application-group paths, and mach registration/lookup under
suite + '.'. A socket avoids launchd registration and cannot auto-launch the app.
No additional network entitlement or temporary sandbox exception is needed.
Signed app/appex App Group provisioning, actual sandbox connectivity and
LOCAL_PEERTOKEN behavior must be verified on a signed installation; unsigned
unit tests cannot establish these properties.

Threat boundary: browser popup is trusted extension code; page scripts are not.
The authenticated extension supplies tab/frame/origins, and is responsible for
validating navigation again inside the target frame. The app issues short-lived,
one-use item capabilities bound to those coordinates and the vault generation.
Lock/account transitions invalidate capabilities; requests recheck after awaits.
No background unlock, automatic fills, values in logs, or persisted plaintext.
Limits bound request/response bytes, item count, per-minute requests and socket
waits. A malicious same-team different identifier is denied. An attacker who
can replace correctly signed trusted app/extension code is outside this boundary.


### Safari bridge security review
The connected native handler is reachable by extension messages; a user gesture cannot be verified by the native app. Treat every request as untrusted, require one-use grants bound to vault generation and frame coordinates, and limit each session to 10 requests per minute (including summaries and fills). `webNavigation` supplies frame coordinates; optional host permissions allow explicitly selected cross-origin card frames and are removed after fill. Inline popup confirmation explains HTTP exposure for identities/cards; login HTTP is refused except literal loopback hosts. Opaque origins are refused using the document's effective `self.origin`. DOM filling selects one form and visible eligible controls only; page script can still observe filled values.

Both local peers require same-team code signatures and Hardened Runtime, including development builds. The app challenges the extension with a cryptographic random nonce before reading a request. Both sides compare complete audit tokens (including pidversion) after reads and revalidate signing against the captured token before using data. Socket reads and writes share a two-second overall deadline; actor work prepares data, while the socket thread performs I/O. Listener errors retry with bounded backoff, and endpoint inode replacement triggers rebinding. No secret payloads or paths are logged.

### Fill path revision (2026-12-16)
Popup: opening it injects `fields.js` into the top frame (activeTab) and runs
`vaultpassDetect`, which reads field metadata only, to preselect the kind (one-time code,
login, card, identity, then documents); otherwise the last kind is used. localStorage
holds that kind name and nothing else. Summaries load at once; rows show the title plus
the username (logins), brand and last four digits (cards) or name and email
(identities); the first row has focus, arrows move, Return fills, Escape closes, and
the popup closes after a successful fill. Opening the popup is not consent to fill:
every value still needs a click on one item. `_execute_action` gets Control-Shift-F.
Native order: the provider suggested by a "Sign in with" choice, then the item last used
for this kind and origin (a one-time code list falls back to the last login used),
favorites, then name. These are item IDs held in `SafariFillSession` for one vault
generation; lock, sign-out and account switch forget them. Requests per minute: 30.

Sign in with: a matched site login whose ItemMetadata links a provider (resolved with
`resolveSignInChain`) is labelled "Sign in with <provider> — <provider username>". If it
has no password, choosing it fills nothing, names the button to press and remembers the
provider for that tab for five minutes (newest hint from any tab when the provider opens
in its own window). On the provider page the provider is filled only through its own URI
match and is merely listed first. Re-prompt, deleted or non-login links show the name
without a username and suggest nothing; cycles or missing links show no label.

Documents: passport, licence and SSN kinds list only identities holding that value and
require `confirmSensitive: true`, sent only after the popup's per-fill confirmation that
names the field, the item and the receiving origin.

Field rules: explicit autocomplete tokens win over hint words (CVC, postal code and phone
fields were previously refused); autocomplete="off" is ignored because fills are explicit;
new-password and confirmation boxes are never filled; masked inputs default to the
password unless they name another secret, and PIN boxes are skipped. The form with the
most matching fields that has at least one field on screen is filled, including its
fields below the fold; off-canvas, smaller than 4×4 pt or near-transparent inputs are
skipped. Split one-time codes and grouped card numbers continue into following unlabeled
boxes and are filled only when the whole value fits. A card provider's frames of the one
origin the user confirmed are all filled (one frame per field is common).

Native statuses: ok, locked, unavailable (no listener: VaultPass not running), untrusted
(peer signature check failed) and rejected. While locked or unavailable the popup retries
every two seconds for 90 seconds; locked replies do not count against the rate limit.
Debug builds: the extension verifies the app's Hardened Runtime flag, so the app's Debug
configuration must enable Hardened Runtime as Release does; ad-hoc builds fail closed
with a logged reason.

### Credential provider revision (2026-12-16)
No-UI requests (password, one-time code, passkey) always return userInteractionRequired:
an offline session exists only inside a picker. When the system then shows the picker
for a record chosen in QuickType, a successful unlock completes that record at once.
UV is set only after an unlock (master password or Touch ID) inside the current
request's picker, replacing the second LocalAuthentication prompt. Every entry point
resets request state; `cancel` and the complete calls run at most once. Unsupported
algorithms or malformed registration requests return failed; an excluded credential
returns matchedExcludedCredential; an incomplete offline vault refuses registration with
an inline explanation instead of misreporting an excluded credential. Picker rows show
the username and whether the row is a password, passkey or code. Vault mutations in the
app call `CredentialIdentitySync.vaultItemsChanged`, which re-indexes immediately unless
a lock or sign-out cleared the index meanwhile.

### International phone numbers and addresses (2026-12-16)
`PhoneNumber` (Domain/Utilities, Foundation only, all three targets) splits a stored number
into calling code and national part: ITU-T E.164 code table with longest-prefix match,
"+"/"00", separators, extensions kept apart, trunk prefixes (Italy, San Marino and Vatican
keep the leading 0; +7 uses 8; +36 uses 06). A number written without a calling code
gets one only from an explicit default region; the Safari projection passes none, so
such a number is filled exactly as stored and country controls stay untouched.
Payload for identities: "tel" (as stored), "tel-national" (with trunk prefix), and only
when a calling code is stored: "tel-country-code", VaultPass-internal "tel-e164",
"tel-subscriber", "tel-region" (unique code, or the identity's own country for shared
codes; never guessed), NANP "tel-area-code"/"tel-local*", "tel-extension".
Page side: the calling-code control (autocomplete, label, or a dropdown whose options
show "+NN") is filled first, by code and region; a shared code without a known region
chooses nothing. If it was set, the phone box takes the national part; otherwise the
stored form, E.164 or national digits, whichever satisfies maxlength, numeric input type
and the page's pattern. Two or three boxes for one number (prefix dropdown 010/011,
3-4-4, NANP 3-3-4) are split; two separate phone fields are not. Fax and pager fields
never receive the number; OTP prompts that mention a phone stay one-time-code fields.
Labels cover English, Korean, Japanese, Chinese, German, French, Spanish, Italian and
Portuguese. Addresses: country dropdowns match codes and names in the page language,
the browser language and English; US state names and codes map both ways; Korean and
Japanese region names match a single unambiguous prefix (서울 ↔ 서울특별시, 東京 ↔ 東京都);
split postal boxes (〒123-4567) and ZIP+4 into five-digit boxes are handled; kana reading
fields are skipped.

### Gaps against full-featured managers (2026-12-16)
- Username-first sign-in: supported. Page one fills the username (or email) only; page
  two lists the same login first ("last used here") and fills the password.
- Automatic capture after submit: still not built. It needs a content script on every site
  (host permission for all sites); activeTab grants access only after the user invokes the
  extension and ends at navigation. Save Login and the generator below cover it on demand.

### Save Login and password generator (2026-12-16)
- Popup "Save login…" (login kind, top frame only): after the click, `vaultpassReadLogin`
  reads the visible form whose password box is filled (focused form first). On a
  change-password form it takes the new password; a differing confirmation, or two
  unlabeled boxes with different values, is refused, not guessed. The values go once over
  the authenticated bridge as `action: "save"` and are dropped from the popup.
- Bridge: `save`/`generate` share the per-minute budget, require `kind: login`, `frameID 0`,
  `origin == topOrigin` from the tab, username ≤512 (no control characters), password
  ≤1024, rules ≤512, lengths 0…1024, and exactly one of `password` / `saveToken`.
  HTTP is accepted for these two actions; the popup asks first and the sheet warns.
  New statuses: `readOnly`, `unsatisfiable` (additive; existing messages unchanged).
- App (`SafariSaveCoordinator`): never saves on its own. It opens `SafariSaveLoginView`,
  prefilled: a new login bound to the tab origin, or an update of a login whose own URIs
  match (same matcher as filling), defaulting to the one with the same username. The sheet
  lists the changes; an update goes through `EditVaultItemUseCase`, so the old password
  moves to password history. Re-prompt logins need the master password
  (`VerifyMasterPasswordUseCase`). Offline read-only vaults refuse before anything is kept.
- Lifetime: credentials live only in the coordinator and the sheet model; dropped on
  cancel, sheet dismissal, `.vaultDidLock`, epoch change, vault generation change, and
  after 5 minutes. Locked vault: the bridge answers `locked` before decoding. Nothing is
  logged except error types.
- "Generate password": `vaultpassSignupInfo` reads minlength/maxlength/`passwordrules` of the
  new-password boxes (labels in en/ko/ja/zh/de/fr/es). The app generates with the user's
  saved generator settings (passphrase only when the page states no rules; otherwise
  character classes narrowed to the page's simple rules, length clamped 5…128, else
  `unsatisfiable`). The reply carries the password and a single-use `saveToken`; the popup
  fills new + confirmation boxes of one form (never a current-password box, nothing unless
  it fits every box), forgets the value, and sends `save` with the token. Fill failure
  still opens the sheet, which offers Copy. If the popup closes first, the sheet opens
  after 15 seconds anyway. Tokens are bound to origin and vault generation.
- Not done: custom special-character sets in `passwordrules` (symbols are then turned off
  unless required); shadow-DOM forms; multi-step sign-up across pages.

### Identity document fills (2026-12-16)
- Kinds (additive to the bridge format): `kr-rrn` (주민등록번호), `jp-my-number` (個人番号),
  `jp-residence-card` (在留カード番号), besides `passport-number`, `license-number`, `ssn`.
  All six need the popup's per-fill confirmation naming the number and the site, and fill
  the top frame only. An item is listed only when it holds that number; template numbers
  are read only from the template that defines them (`SafariFillProjection.documentNumber`).
- One national number per fill. Companions from the same document: `document-expiry`,
  `document-issued` (yyyy-mm-dd, reformatted for date/month inputs, 8-digit boxes and
  yyyy/mm/dd or yyyy.mm.dd placeholders), and `kr-license-serial` (암호일련번호).
- Labels in Korean, Japanese and English. Split boxes: 주민등록번호 6/7 (the masked back box
  may be unlabeled), マイナンバー 4/4/4, Korean licence 2-2-6-2, or a region dropdown (code or
  name, exact single match) followed by 2-6-2. Without stated box sizes only these known
  layouts are used; anything that does not add up fills none of the boxes.
- Never guess: a label naming two national numbers (여권번호/주민등록번호, 주민등록번호 또는
  외국인등록번호) or a generic one (ID number, 身分証番号, 신분증 번호) is `national-ambiguous`.
  If the chosen form has no box for the requested number and has such a box, nothing is
  filled and the popup says why. "주민(외국인)등록번호" is the single Korean registration
  field and takes the RRN. Dates labelled on a document ("免許証の有効期限", "운전면허 발급일")
  are dates, not numbers.
- Korean licence handling applies only to the stored layout NN-NN-NNNNNN-NN or a region
  name prefix; twelve bare digits (a Japanese licence) are filled as one value.

### Sign in with: automatic provider sign-in (2026-12-16)
Started only by one click on a "Sign in with <provider> — <username>" row whose site login has
no password of its own. Files: `providers.js` (exact provider origins and words, shared by
popup, background and pages), `signin.js` (page logic, top frame only), `background.js`
(driver), `signin-popup.js` (popup helpers), `App/SafariSignInFlow.swift` (app policy).

Flow: the popup asks VaultPass (`signInOptions`) which listed logins qualify; on the click it
requests host permission for that provider's origins only, synchronously in the gesture,
after saying why on the status line. Without permission, or for re-prompt, hidden, chained or
unrecognised links, it falls back to the existing fill (names the button). The background page
asks VaultPass to start a flow (`signInStart`), presses the one confident provider button in the
site's top frame (sign-up wording, ads, hidden or off-canvas elements and links to unrelated
or look-alike hosts are refused; two matches or none: nothing is clicked), then follows the
same tab or the one window it opened (`signInBind`). On an exact provider origin it classifies
the page and asks VaultPass for one step at a time (`signInStep`: account, username, password,
otp), choosing the linked account in a chooser or "Use another account", filling and pressing
the single Next/Sign in button. It stops and says why (popup status, toolbar badge, a notice
on the provider page) at consent or sharing screens (Allow/Continue are never pressed),
CAPTCHA, passkeys or security keys, device approval, codes sent by SMS or email, password
change, error messages, unknown pages, a different signed-in account, a step asked twice,
and for Apple after pressing its button (Apple's form is a cross-origin frame or Safari's own
sheet). Returning to the site (or a subdomain) is success.

App policy (`SafariSignInFlows` actor): provider = the allowlisted provider whose exact
origins match the provider login's own URIs (host-exact `LoginURI.matches`; one provider
only); one hop via `resolveSignInChain`; provider and site logins must be active, not
re-prompt and password-viewable. One flow at a time; bound to tab (or the one bound window),
starting site, item, provider item and provider; 120 s; vault generation; each step once (otp
only after password); any wrong tab, origin or replay ends the flow. Lock, sign-out and
account switch must call `forget()` (bridge wiring). Values go only to the provider page; the
starting site's scripts never receive them; no values in storage or logs (fixed reason words).

Depends on Safari behaviour not yet confirmed in the real browser:
- MV3 non-persistent background page (`"background": {"scripts": [...], "persistent": false}`)
  staying alive while its loop awaits; if Safari unloads it, the flow ends unfilled.
- `permissions.request` from the popup click, and whether a granted provider origin lets
  `scripting.executeScript` run in a tab or window the site opened.
- activeTab still covering the site tab when the background (not the popup) injects.
- `webNavigation.onCreatedNavigationTarget` / `tabs.onCreated.openerTabId` for popup windows.
- `element.click()` from the extension carries no user activation: a site that opens the
  provider with `window.open` may be blocked by the popup blocker (VaultPass then says so after
  8 s and continues if the user presses the button).
- `tabs.get` hiding the URL without host access (treated as "left the provider").
- `browser.action.setBadgeText` per tab, closed shadow roots for the notice.
Review hardening: every await in the driver rechecks flow ID, bound tab and Safari's origin,
and `stop` ends only the flow ID it was given. Consent (approval wording plus an approving
button) is classified before credential fields. Only a single button named Next / Sign in is
pressed, never approval wording (all supported languages); ambiguity is `noSubmit`. A fill is
bound to the inspected document by a per-inspection token, the same state and signature and
the same input elements; one fill per inspection. Scans are bounded, nesting is resolved by
ancestor walks, and page checks back off from 250 ms to 1 s.
Provider pages change often; every unrecognised page is a stop, never a guess.

### Sign in with: native driver for the Safari App Extension (2026-12-16)
Supersedes the JavaScript driver above (background.js, signin.js, signin-popup.js, providers.js
stay until the extension conversion removes them). `SafariExtension/SafariSignInRules.swift`
(both targets) holds the provider table (exact origins, also used by `SafariSignInFlows`), the
multilingual vocabulary and pure rules on `SafariPageSnapshot`: provider button, page state
(consent, CAPTCHA, passkey, approval, error, change, password, code, SMS, username, chooser,
unknown) and step plans naming exact snapshot elements. `SafariSignInDriver` (@MainActor,
observable `status`; `options(for:)`, `start(itemID:)`, `cancel()`) runs on `SafariPageChannel`
and talks to the app through an injected request closure with the unchanged messages.
The content script only reports and applies; no heuristics run in page context.

Rules kept: Safari's origin (`info`) is the only policy origin and the script's own origin and
`isTop` must agree; flow identity, bound tab and origin are rechecked after every await; `stop`
ends only its own flow ID; each step once; consent before credential fields; only one control
named Next/Sign in is pressed, never approval wording; fills and presses carry the document
token and sequence of the snapshot they were planned on, which the script refuses for any other
document, a newer snapshot or a changed element; truncated snapshots are never acted on;
ambiguity stops. Lifetime 118 s in the driver, 120 s in the app. If the extension process
ends, nothing persists and the app's flow expires by itself. Lock and account switch end the
app flow; the next step reply ("locked"/"expired") ends the driver.

Website access (Safari 17+, per site): without access Safari withholds the page address. The
start reports "websiteAccess" for the site; after the press, an address withheld for 3 s means
the provider is not allowed yet, and VaultPass stops with an instruction to allow it on that site.

Provider windows: Safari reports no opener. The first tab that appears within 15 s of the press
and reaches an exact provider origin before any step is bound, once (`signInBind`).

Snapshot facts not available, so deliberately not used: control ancestry (nesting is resolved
by identical label plus geometric containment), ad/footer/navigation context (icon-only
"Google" buttons without sign-in wording or SDK markup are not pressed), form action of
buttons, alert roles and aria-invalid (errors are recognised from visible wording), frame
paths (only CAPTCHA services with their own hosts are recognised from frames).

Depends on Safari behaviour to confirm: page address withheld without website access,
`willNavigate`/window enumeration timing for provider windows, and the content script being
reachable on provider pages after access is granted.
Review hardening (native driver): a provider window is bound only when it is the single tab
opened since the press, on an exact provider origin; two candidates or a provider window next
to another new tab stop ("windows"). Provider URLs that expose `redirect_uri` (also nested in
`continue`/`return_to`/`next`/`followup`) must return to the starting site or its subdomains,
else "wrongSite". Before every fill the driver asks the app `signInCheck` (flow alive, same
generation, bound tab, exact origin, step released, provider login still eligible); a lock,
sign-out or account switch therefore drops the released value unfilled. Values are held only
in the plan of one round. Cancel during `signInStart` ends the new app flow (start generation
token). Password steps without an editable identity box require the page text to name the
linked username ("identity" stop otherwise; snapshots never carry field values). Form-less
fields press only a form-less Next control within the same block (geometry), never another
form's button.

### Safari App Extension conversion (2026-12-16)
Supersedes every Safari Web Extension section above (manifest.json, popup.html/css/js, fields.js,
background.js, signin.js, providers.js, signin-popup.js and SafariWebExtensionHandler are gone).
VaultPassSafariExtension is now a Safari App Extension (`com.apple.Safari.extension`); bundle ID
`us.myong.vaultpass.safari`, product `VaultPassSafariExtension.appex`, App Group, deployment target and
version variables are unchanged.

**Shape.** `SafariExtensionHandler` (SFSafariExtensionHandler) only routes: page messages to
`SafariAppChannel`, navigation to pending requests, popover show/close to `SafariPopoverModel`.
The toolbar popover is SwiftUI (`SafariPopoverView`) hosted by an SFSafariExtensionViewController.
All decisions are Swift and unit-tested on snapshots: field classification and fill plans
(`SafariPageAnalysis`, `SafariFillPlanner`), login reading and new-password forms
(`SafariLoginAnalysis`), card frames (`SafariCardFrames`), sign-in (`SafariSignInRules/Driver`).
The app side (socket, peer code-signature check, grants, `SafariFillRequest`) is unchanged.
List order is `LoginMatchRanking` under the user's `LoginOrder` with `LoginUsage` dates; a
sibling-subdomain login shows its saved host and is never preselected.

**Why one script remains.** An App Extension's native code cannot see or change the DOM:
SFSafariPage offers only messaging, properties, reload and screenshots. Reading form fields
and setting their values needs code in the page, so `vaultpass-page.js` (one file, every frame,
Safari's isolated script world) does exactly three things, each only when asked: report a
bounded snapshot without field values; apply a plan to the elements of that same snapshot
(same document token and sequence, each element rechecked: connected, same tag/type, enabled,
writable, visible; all or nothing); read the typed username/password for an explicit Save
Login. It has no heuristics, keeps no secret, sends nothing on its own, adds nothing to the
page and defines no global. Page text for the sign-in rules lists on-screen text first,
including accessible names, so account chips survive the 4,000-character limit.

**Origin and re-verification.** The origin is always `SFSafariPageProperties.url` of the
active page, never script text. Every request carries the expected origin; a navigation, an
origin change or a reply from another page fails it. Before values are requested from the app
the page is re-read; the plan is made from a fresh snapshot and names its document token.

**Frames (card fields only).** Each frame's script answers with its own origin, ancestor
origins and a random document token. A sub-frame is offered only if it is HTTPS, its last
ancestor is the top page's origin, the frame it sits in is a visible iframe of the top page,
and it shows card fields; the user then confirms that frame origin by name. The fill names
the token; other frames ignore it. Passwords, one-time codes, identity numbers, Save Login,
Generate Password and pressing buttons stay top-frame only (the script refuses press/read in
sub-frames; the model sends only `cc-*` values to a frame).
*Remaining trust assumption:* a frame's own origin and ancestor list are reported by the page
script. A compromised web content process could lie about them; Safari's per-site access and
the user's by-name confirmation are the guard. The SDK headers say nothing about delivering
`dispatchMessageToScript` to sub-frame scripts; this must be confirmed on a signed install
(Stripe, Adyen, Toss, PortOne checkouts) before release. If it does not work, card frames show
the access hint and nothing is filled; no workaround is attempted.

**Website access.** `SFSafariWebsiteAccess` Level `All`: shops are arbitrary, so no URL list
would work. Safari still asks per site (or the user allows all). Without access the popover
says how to allow the site (Safari Settings > Extensions > VaultPass Safari AutoFill) and that
pages already open need one reload; a page whose script does not answer shows "reload".
A payment frame from another site needs access to that site too; the popover says so.

**Private browsing.** The extension stores nothing about pages, items or sites; the only
stored value is the last kind chosen. In a private window a fill is not recorded in
`LoginUsage`, so no trace of it reaches the App Group. The app's in-memory last-used hint
(per origin, cleared on lock) still applies while the window is open.

**Tests (unrun).** SafariPageAnalysisTests (ported fields.js cases, visibility, forms, frames,
decoding, ranking), SafariPageScriptTests (real vaultpass-page.js in an offscreen WKWebView:
snapshot, fill, stale/other document, all-or-nothing, read login, account-chip text),
SafariPopoverModelTests (fake page and app). Scripts/test-safari-*.cjs were removed; CI keeps
`node --check` on vaultpass-page.js.

#### Review fixes (2026-12-16)
- Popover flows carry a session number; closing (or reopening) changes it, cancels owned
  tasks, and every flow re-checks it after each suspension, so late replies neither refill
  the list nor carry received values into the page. Rows older than 15 s renew their grant
  (the app's last 20 s) by listing again for the re-verified page before a fill.
- Requests carry `privateWindow` (Safari's page property); the app session then records no
  last-used entry and no sign-in hint, and the extension records no `LoginUsage`.
- The handler drops everything but replies to waiting requests (`SafariReplyGate`: correlation
  ID, per-request allowance, 400/s) before converting, and converts within a node/character budget.
- The script re-checks each target with the complete visibility rule (same as Swift), its
  identity (tag, type, autocomplete, name, id, labels, placeholder, form), immediately before
  each write; passwords are written last and any change stops the fill ("changed"). Open
  shadow roots are traversed in place (bounded); closed ones are not readable by design.
- Card frames: a frame's own report (origin, ancestors, viewport size) must match exactly one
  iframe measured by its parent (source origin, content-box size) at every level, and that
  iframe must be visible. A second match (for example a hidden same-origin, same-size sibling)
  makes it ambiguous and nothing is offered. A per-frame nonce is not possible without a
  page-visible channel (postMessage), which the script must not use.
- Password boxes whose labels name a new or confirmation password (any language
  `passwordRole` knows) are never classified as the current password.

#### Speed (2026-12-16)
Budgets: first rows < 100 ms with 5,000 items; choose → filled < 150 ms. Signposts
(`com.vaultpass` / SafariPerformance, no hosts or names): `popover-open`, `list`, `fill`, `index-build`.
- Page load: the script only registers its listener; no observers, timers or messages.
- Open: the popover shows a skeleton at once. Tab and page properties are read (two Safari
  calls), then the app's list (by host) and the page snapshot run in parallel; the snapshot
  only refines (kind detection, HTTP note). Sign-in options update rows afterwards. A page
  without the script answers nothing and shows "reload" after 1.5 s; frames are asked only
  when a card is chosen and the page itself has none, and the wait ends as soon as every
  reported frame answered (300 ms at most).
- App: one kept, verified socket connection (signatures checked fully once, then audit token
  and code validity per request; own team and requirements compiled once). Connections are
  served on their own threads. `SafariItemIndex` maps registrable domain → logins, keeps card
  and identity rows and one-time-code availability, and is rebuilt only when the vault's
  fingerprint changes, inside the session actor. No TOTP code is computed until an OTP fill;
  rows carry only what the list shows.
- Fill: origin re-check, one app request (two if the grant is older than 15 s or the target
  became a frame), one fill message. The snapshot from opening is reused for 10 s; the script
  re-checks every element anyway, and a stale answer triggers one fresh read.
- Snapshot: one walk (open shadow roots in place, 30,000-node budget), style facts memoized per
  ancestor, reads only (one layout), hit tests skipped for hidden elements.
- Toolbar validation is constant; no badge or icon work.

#### Compared with 1Password's Safari extension
Built: popover search, keyboard (↓/↑/Return/Escape), favorites first with a star, logins with
saved-host notes, one-time codes, cards (including confirmed payment frames), addresses and
identities, identity documents, Generate Password, Save Login, "Sign in with" automation,
right-click "Fill with VaultPass…" (opens the popover). Inline password and passkey suggestions
in fields come from VaultPass's credential provider through macOS AutoFill, not from this extension.
Partial: updating an existing login goes through the Save Login sheet; no automatic submit.
Not possible in a Safari App Extension under these rules: a VaultPass menu drawn inside the page's
fields (would need UI injected into the page, visible to and scriptable by it); a keyboard
shortcut (App Extensions have no command API; a page key listener would read keystrokes);
detecting form submission to offer saving automatically (would need page observers);
autofill on page load. Opening the popover from the extension is possible only from the
toolbar or the context menu.
