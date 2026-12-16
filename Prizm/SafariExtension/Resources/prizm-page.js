/* Prizm's only page script (Safari App Extension content script, every frame).
   It decides nothing and does nothing until the extension asks. It never sends a message on
   its own, keeps no value, adds nothing to the page and defines no global: it lives in
   Safari's isolated script world, inside this closure. All analysis is Swift
   (SafariPageAnalysis); this file only reports facts and applies a plan to exactly the
   elements a snapshot named, after rechecking them. Contract: SafariPageSnapshot.swift. */
(() => {
    'use strict';
    if (typeof safari === 'undefined' || !safari.self || !safari.extension) return;
    const LIMIT = {fields: 300, controls: 300, frames: 50, options: 300, totalOptions: 3000, text: 512, page: 4000, nodes: 30000, texts: 30000, near: 120};
    const isTop = window === window.top;
    let token = null;
    let sequence = 0;
    // Element references of the latest snapshot only; replaced by every new snapshot.
    let elements = [];

    function documentToken() {
        if (!token) {
            const bytes = new Uint8Array(16);
            crypto.getRandomValues(bytes);
            token = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
        }
        return token;
    }
    const text = (value, limit) => String(value == null ? '' : value).replace(/\s+/g, ' ').trim().slice(0, limit || LIMIT.text);
    const box = r => ({x: r.left, y: r.top, width: r.width, height: r.height});

    function clipPathOK(value) {
        const path = String(value || 'none').trim().toLowerCase();
        return path === 'none' || /^inset\(\s*0(?:px|%)?(?:\s+0(?:px|%)?){0,3}(?:\s+round\b[^)]*)?\)$/.test(path);
    }

    /* The element's parent, crossing out of an open shadow root to its host. */
    const up = node => node.parentElement || (node.parentNode && node.parentNode.host) || null;

    /* Style facts of an element and everything above it, as seen by a descendant. Within one
       snapshot they are computed once per ancestor (shared by every field below it), so a
       page with thousands of elements costs one style read per node, and the snapshot only
       reads layout, never writes, so the browser lays out once. */
    const ROOT = {hidden: false, opacity: 1, clipped: false, box: {left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity}};
    let memo = null;

    function own(node, style, above) {
        const opacity = Number(style.opacity);
        return {
            hidden: above.hidden || !!node.hidden || !!node.inert || style.visibility !== 'visible' || style.display === 'none',
            opacity: above.opacity * (Number.isFinite(opacity) ? opacity : 1),
            clipped: above.clipped || !clipPathOK(style.clipPath) || (!!style.clip && style.clip !== 'auto' && /absolute|fixed/.test(style.position || '')),
            box: above.box
        };
    }

    function ancestry(node, depth) {
        if (!node || node.nodeType !== 1 || depth > 256) return ROOT;
        if (memo && memo.has(node)) return memo.get(node);
        const style = getComputedStyle(node);
        const facts = own(node, style, ancestry(up(node), depth + 1));
        if (node !== document.documentElement && node !== document.body && !/^(?:inline|contents)$/.test(style.display || '')) {
            const overflow = style.overflowX + ' ' + style.overflowY;
            if (/hidden|clip|auto|scroll/.test(overflow)) {
                const clip = node.getBoundingClientRect();
                if (clip.width < 4 || clip.height < 4) facts.clipped = true;
                else if (/hidden|clip/.test(overflow)) {
                    const b = facts.box;
                    facts.box = {left: Math.max(b.left, clip.left), top: Math.max(b.top, clip.top),
                                 right: Math.min(b.right, clip.right), bottom: Math.min(b.bottom, clip.bottom)};
                }
            }
        }
        if (memo) memo.set(node, facts);
        return facts;
    }

    const POINTS = [[0.5, 0.5], [0.25, 0.5], [0.75, 0.5], [0.5, 0.3], [0.5, 0.7], [0.25, 0.3], [0.75, 0.3], [0.25, 0.7], [0.75, 0.7]];

    /* Facts only; SafariPageAnalysis.usable decides. */
    function visibility(el) {
        // Hidden the cheap way (menus, closed dialogs): no ancestor styles, no hit tests.
        if (!el.getClientRects().length || (el.checkVisibility && !el.checkVisibility({visibilityProperty: true}))) {
            return {rendered: el.getClientRects().length > 0, hiddenByStyle: true, opacity: 0, clipped: false, sampledPoints: 0, ownPoints: 0,
                    visibleRect: {x: 0, y: 0, width: 0, height: 0}};
        }
        const r = el.getBoundingClientRect();
        const f = own(el, getComputedStyle(el), ancestry(up(el), 0));
        const facts = {rendered: true, hiddenByStyle: f.hidden, opacity: f.opacity, clipped: f.clipped, sampledPoints: 0, ownPoints: 0};
        const left = Math.max(r.left, f.box.left), top = Math.max(r.top, f.box.top);
        const right = Math.min(r.right, f.box.right), bottom = Math.min(r.bottom, f.box.bottom);
        const width = Math.max(0, right - left), height = Math.max(0, bottom - top);
        facts.visibleRect = {x: left, y: top, width, height};
        if (width > 0 && height > 0 && !f.hidden) {
            // Hit-test in the element's own tree so a field inside a shadow root can hit itself.
            const root = el.getRootNode && el.getRootNode().elementFromPoint ? el.getRootNode() : document;
            // Center first. One own point is enough for the verdict (`visible`: some sampled point
            // is the element's), so the other eight are tried only while none was found.
            for (const [fx, fy] of POINTS) {
                const x = left + width * fx, y = top + height * fy;
                if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
                facts.sampledPoints++;
                const hit = root.elementFromPoint(x, y);
                const label = hit && hit.closest ? hit.closest('label') : null;
                if (hit && (hit === el || el.contains(hit) || (label && label.control === el))) { facts.ownPoints++; break; }
            }
        }
        return facts;
    }

    /* The same rule as SafariPageAnalysis.visible (keep the two in step), on live facts. */
    function visibleNow(el) {
        const r = el.getBoundingClientRect(), f = visibility(el), shown = f.visibleRect;
        if (!f.rendered || f.hiddenByStyle || f.opacity < 0.1 || f.clipped) return false;
        if (r.width < 4 || r.height < 4 || r.right <= 0 || r.left >= innerWidth || r.bottom + scrollY <= 0) return false;
        if (shown.width < 4 || shown.height < 4 || shown.width * shown.height < r.width * r.height * 0.25) return false;
        return f.sampledPoints === 0 || f.ownPoints > 0;
    }

    /* Text of an element without the form controls inside it: a <label> around a <select> or
       <textarea> would otherwise report every option, or the text typed as default value. */
    const QUIET = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'SELECT', 'TEXTAREA', 'BUTTON', 'svg']);
    function plain(root, limit) {
        let out = '';
        (function each(node) {
            for (let child = node.firstChild; child && out.length < limit * 2; child = child.nextSibling) {
                if (child.nodeType === 3) out += child.data;
                else if (child.nodeType === 1 && !QUIET.has(child.tagName)) { out += ' '; each(child); out += ' '; }
            }
        })(root);
        return text(out, limit);
    }

    /* `labels`: the element's <label>s in document order. */
    const labelText = labels => text(Array.from(labels || []).map(l => plain(l, LIMIT.text)).join(' '));

    /* Text of the elements an ARIA attribute names, in the element's own tree. */
    function referenced(el, attribute) {
        const ids = el.getAttribute(attribute);
        if (!ids) return '';
        const root = el.getRootNode ? el.getRootNode() : document;
        return text(ids.split(/\s+/).slice(0, 4).map(id => {
            const found = id && root.getElementById ? root.getElementById(id) : null;
            return found && found !== el ? plain(found, LIMIT.near) : '';
        }).join(' '), LIMIT.near * 2);
    }

    /* Names that frameworks and payment libraries give a field outside name and id. */
    const DATA = ['data-field', 'data-field-name', 'data-fieldname', 'data-name', 'data-label', 'data-testid', 'data-test', 'data-test-id', 'data-qa',
                  'data-cy', 'data-automation-id', 'data-stripe', 'data-recurly', 'data-braintree-name', 'data-encrypted-name', 'data-checkout',
                  'formcontrolname', 'ng-model', 'v-model', 'data-bind'];
    const dataHint = el => text(DATA.map(name => el.getAttribute(name)).filter(Boolean).join(' '), LIMIT.near * 2);

    /* What the field was when Swift classified it: a node later reused as another field
       (new password, other form, other label) no longer matches. */
    function identity(el, labels) {
        return [el.tagName, el.type, el.getAttribute('autocomplete') || '', el.name || '', el.id || '', labelText(labels || el.labels),
                text(el.getAttribute('aria-label')), text(el.getAttribute('placeholder')), referenced(el, 'aria-labelledby'),
                text(el.getAttribute('title')), dataHint(el)].join('\u0000');
    }

    function formIndex(forms, form) {
        if (!form) return null;
        if (!forms.has(form)) forms.set(form, forms.size);
        return forms.get(form);
    }

    const HEADING = /^H[1-6]$/;

    /* The one pass over the document: form controls, buttons, frames, labels, and for every
       field the nearest heading and the last texts before it. In document order, descending
       into open shadow roots in place; closed ones stay private to the page by design.
       Structure only: it reads no style and no layout. Bounded. */
    function scan() {
        const found = {fields: [], controls: [], frames: [], alerts: [], labels: [], buttons: [], roots: [], hosts: [], truncated: false};
        let budget = LIMIT.nodes, texts = LIMIT.texts, heading = '', near = [], last = null;
        (function each(root, depth) {
            found.roots.push(root);
            let node = root.firstChild;
            while (node) {
                let enter = true;
                if (node.nodeType === 3) {
                    if (texts > 0 && /\S/.test(node.data)) {
                        texts--;
                        const value = text(node.data.slice(-LIMIT.near * 2)).slice(-LIMIT.near);
                        near.push({parent: node.parentNode, value});
                        if (near.length > 3) near.shift();
                        if (last && !last.after) last.after = value.slice(0, 20);
                    }
                } else if (node.nodeType === 1) {
                    if (--budget < 0) { found.truncated = true; return; }
                    const tag = node.tagName;
                    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') {
                        const type = node.type;
                        if (type !== 'hidden') {
                            last = {el: node, near, heading, after: ''};
                            found.fields.push(last);
                            near = [];
                        }
                        if (tag === 'INPUT' && (type === 'submit' || type === 'button' || type === 'image')) {
                            found.controls.push(node);
                            if (type === 'submit') found.buttons.push({el: node, fields: found.fields.length});
                        }
                        enter = false;   // Options and default values are not page text.
                    } else if (tag === 'IFRAME') {
                        found.frames.push(node);
                        enter = false;
                    } else if (tag === 'BUTTON' || (tag === 'A' && node.hasAttribute('href'))) {
                        found.controls.push(node);
                        if (tag === 'BUTTON' && node.type === 'submit') found.buttons.push({el: node, fields: found.fields.length});
                        enter = false;   // "Show" or "Forgot password?" names no field.
                    } else if (QUIET.has(tag)) {
                        enter = false;
                    } else {
                        if (tag === 'LABEL') found.labels.push(node);
                        const role = node.getAttribute('role');
                        if (HEADING.test(tag) || tag === 'LEGEND' || role === 'heading') heading = plain(node, LIMIT.near);
                        else if (role === 'button' || role === 'link') found.controls.push(node);
                        if (found.alerts.length < 10 && (role === 'alert' || node.getAttribute('aria-live') === 'assertive')) found.alerts.push(node);
                    }
                    if (node.shadowRoot && depth < 8) each(node.shadowRoot, depth + 1);
                    else if (tag.includes('-') && found.hosts.length < 500) found.hosts.push(node);
                    if (found.truncated) return;
                }
                if (enter && node.firstChild) { node = node.firstChild; continue; }
                while (!node.nextSibling) {
                    node = node.parentNode;
                    if (!node || node === root) return;
                }
                node = node.nextSibling;
            }
        })(document, 0);
        return found;
    }

    /* The pass is kept for the next snapshot while the document's structure stays the same, so
       reading a page again costs only the live facts of its fields. The observer exists only
       after the extension asked once, runs nothing but this, and ends at the first change. */
    let kept = null;
    let observer = null;
    function structure() {
        const current = kept && observer && !observer.takeRecords().length && kept.fields.length && !kept.truncated
            && !kept.hosts.some(host => host.shadowRoot);
        if (current) return kept;
        if (observer) observer.disconnect();
        const found = scan();
        kept = found;
        const watching = new MutationObserver(() => { watching.disconnect(); if (kept === found) kept = null; });
        for (const root of found.roots) {
            watching.observe(root, {childList: true, characterData: true, subtree: true, attributes: true, attributeFilter: ['for', 'id', 'type', 'role', 'href']});
        }
        observer = watching;
        return found;
    }

    function snapshot(options) {
        memo = new Map();
        try { return collect(options); } finally { memo = null; }
    }

    function collect(options) {
        sequence += 1;
        elements = [];
        const forms = new Map();
        const found = structure();
        let truncated = found.truncated;
        // One lookup per <label>, not a search of the tree for every field.
        const labels = new Map();
        for (const label of found.labels) {
            const control = label.control;
            if (control) { if (labels.has(control)) labels.get(control).push(label); else labels.set(control, [label]); }
        }
        const groups = new Map();
        const fields = [];
        let options_left = LIMIT.totalOptions;
        for (const {el, near, heading, after} of found.fields) {
            if (fields.length >= LIMIT.fields) { truncated = true; break; }
            const element = elements.length;
            const own = labels.get(el) || [];
            elements.push({el, identity: identity(el, own), form: el.form});
            const rect = box(el.getBoundingClientRect());
            const tag = el.tagName.toLowerCase();
            const field = {
                element, tag, type: text(el.type), name: text(el.name), idAttribute: text(el.id),
                autocomplete: text(el.getAttribute('autocomplete')), label: labelText(own),
                ariaLabel: text(el.getAttribute('aria-label')), placeholder: text(el.getAttribute('placeholder')),
                form: formIndex(forms, el.form), maxLength: el.maxLength > 0 ? el.maxLength : null, minLength: el.minLength > 0 ? el.minLength : null,
                pattern: text(el.getAttribute('pattern')), inputMode: text(el.inputMode || el.getAttribute('inputmode')),
                passwordRules: text(el.getAttribute('passwordrules') || (el.form && el.form.getAttribute('passwordrules'))),
                disabled: !!el.disabled, readOnly: !!el.readOnly, ariaInvalid: el.getAttribute('aria-invalid') === 'true', hasValue: tag === 'select' ? el.selectedIndex > 0 : String(el.value || '') !== '',
                labelledBy: referenced(el, 'aria-labelledby'), described: referenced(el, 'aria-describedby'), title: text(el.getAttribute('title')),
                dataHint: dataHint(el), legend: groupName(el, groups), heading, before: '', after,
                rect, visibility: visibility(el)
            };
            field.before = nearby(el, near, field, fields[fields.length - 1]);
            if (tag === 'select') {
                // Disabled options are left out; the selected one is reported by its position in this list.
                const usable = Array.from(el.options).slice(0, Math.min(LIMIT.options, Math.max(0, options_left))).filter(o => !o.disabled);
                options_left -= usable.length;
                if (usable.length < el.options.length) truncated = true;
                field.options = usable.map(o => ({value: String(o.value).slice(0, LIMIT.text), text: text(o.text)}));
                const selected = usable.indexOf(el.options[el.selectedIndex]);
                field.selectedOption = selected >= 0 ? selected : null;
            }
            fields.push(field);
        }
        const controls = [];
        const picked = options.controls ? pickControls(found.controls) : [];
        if (picked.length < (options.controls ? found.controls.length : 0)) truncated = true;
        for (const el of picked) {
            const element = elements.length;
            elements.push({el, identity: identity(el, labels.get(el) || []), form: el.form || null});
            let hrefHost = '', hrefScheme = '', hrefPath = '';
            if (el.tagName === 'A') {
                // The path only: a query string can carry tokens and addresses.
                try { const url = new URL(el.href, location.href); hrefHost = url.host; hrefScheme = url.protocol.replace(':', ''); hrefPath = url.pathname.slice(0, 128); }
                catch (e) { hrefScheme = 'invalid'; }
            }
            const image = el.querySelector ? el.querySelector('img[alt]') : null;
            let formActionHost = '';
            const action = el.getAttribute('formaction') || (el.form && el.form.getAttribute('action'));
            if (action) { try { formActionHost = new URL(action, location.href).host; } catch (e) { formActionHost = ''; } }
            const landmark = el.closest ? el.closest('nav,footer,aside,header,[role=navigation],[role=contentinfo],[role=complementary],[role=banner]') : null;
            const landmarkName = !landmark ? '' : ({navigation: 'nav', contentinfo: 'footer', complementary: 'aside', banner: 'header'})[landmark.getAttribute('role')] || landmark.tagName.toLowerCase();
            controls.push({
                element, tag: el.tagName.toLowerCase(), role: text(el.getAttribute('role')), text: text(el.textContent || el.value),
                ariaLabel: text(el.getAttribute('aria-label')), title: text(el.getAttribute('title')), imageAlt: text(image && image.alt),
                idAttribute: text(el.id), classes: Array.from(el.classList || []).slice(0, 32).map(c => text(c, 128)),
                dataProvider: providerHint(el), iconText: iconText(el), hrefHost, hrefScheme, hrefPath,
                formActionHost, landmark: landmarkName,
                form: formIndex(forms, el.form || null), disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
                rect: box(el.getBoundingClientRect()), visibility: visibility(el)
            });
        }
        const frames = [];
        for (const frame of found.frames) {
            if (frames.length >= LIMIT.frames) { truncated = true; break; }
            let srcOrigin = '';
            try { srcOrigin = new URL(frame.src, location.href).origin; } catch (e) { srcOrigin = ''; }
            // The content box is the embedded document's viewport: Swift matches each frame's
            // own report to exactly one measured iframe by origin and this size.
            const style = getComputedStyle(frame);
            const contentWidth = frame.clientWidth - (parseFloat(style.paddingLeft) || 0) - (parseFloat(style.paddingRight) || 0);
            const contentHeight = frame.clientHeight - (parseFloat(style.paddingTop) || 0) - (parseFloat(style.paddingBottom) || 0);
            frames.push({srcOrigin, contentWidth, contentHeight, rect: box(frame.getBoundingClientRect()), visibility: visibility(frame)});
        }
        let active = document.activeElement;
        while (active && active.shadowRoot && active.shadowRoot.activeElement) active = active.shadowRoot.activeElement;
        const focused = elements.findIndex(entry => entry.el === active);
        return {
            document: documentToken(), sequence, scriptOrigin: location.origin, isTop,
            ancestorOrigins: Array.from(location.ancestorOrigins || []),
            viewport: {x: scrollX, y: scrollY, width: innerWidth, height: innerHeight},
            language: text(document.documentElement && document.documentElement.lang, 35),
            conditionalPasskey: found.fields.some(entry => /(?:^|\s)webauthn(?:\s|$)/i.test(entry.el.getAttribute('autocomplete') || '')),
            formCount: forms.size, formHints: formHints(forms, found.buttons), looseHint: buttonTexts(found.buttons.filter(b => !b.el.form && b.fields > 0)), fields, controls, frames, focusedField: focused >= 0 && focused < fields.length ? focused : null,
            pageText: options.pageText ? pageText() : '',
            alerts: (options.controls ? found.alerts : []).filter(el => el.getClientRects().length).map(el => text(el.textContent)).filter(Boolean),
            truncated
        };
    }

    /* Attributes sign-in widgets name their provider in. */
    const PROVIDER = ['data-provider', 'data-social', 'data-oauth', 'data-oauth-provider', 'data-auth-provider', 'data-login-provider', 'data-idp',
                      'data-connection', 'data-strategy', 'data-identity-provider', 'data-sso', 'data-service', 'data-network', 'data-platform'];
    const providerHint = el => text(PROVIDER.map(name => el.getAttribute(name)).filter(Boolean).join(' '), 128);

    /* Names of icons inside a control: an SVG <title>, aria-label or title of a child, the
       symbol an SVG <use> draws ("#google-logo"). Logos often are the only label a button has. */
    function iconText(el) {
        if (!el.querySelectorAll) return '';
        const out = [];
        for (const child of Array.from(el.querySelectorAll('svg title,[aria-label],[title],use')).slice(0, 8)) {
            const value = child.tagName.toLowerCase() === 'title' ? child.textContent
                : child.tagName.toLowerCase() === 'use' ? (child.getAttribute('href') || child.getAttribute('xlink:href') || '').replace(/^.*#/, '')
                : child.getAttribute('aria-label') || child.getAttribute('title');
            if (value) out.push(value);
        }
        return text(out.join(' '), 128);
    }

    /* At most LIMIT.controls, in document order. When a page has more, buttons that name a
       sign-in or a provider are kept first, then other buttons, then links. */
    const SIGN_IN = /sign.?in|log.?in|log.?on|continue|passkey|google|apple|microsoft|facebook|github|twitter|kakao|naver|line|yahoo|amazon|linkedin|로그인|ログイン|登录|登入|anmelden|connexion|iniciar|accedi|entrar/i;
    function pickControls(all) {
        if (all.length <= LIMIT.controls) return all;
        const rank = el => {
            const named = SIGN_IN.test([el.textContent, el.value, el.getAttribute('aria-label'), el.getAttribute('title'), providerHint(el)].join(' ').slice(0, 400));
            const button = el.tagName !== 'A' && el.getAttribute('role') !== 'link';
            return named ? (button ? 0 : 1) : button ? 2 : 3;
        };
        const kept = new Set(all.map((el, index) => ({el, index, rank: rank(el)}))
            .sort((a, b) => a.rank - b.rank || a.index - b.index).slice(0, LIMIT.controls).map(entry => entry.el));
        return all.filter(el => kept.has(el));
    }

    /* The name of the fieldset or ARIA group around a field, read once per group. */
    function groupName(el, groups) {
        const group = el.closest('fieldset,[role=group],[role=radiogroup]');
        if (!group) return '';
        if (!groups.has(group)) {
            const legend = group.tagName === 'FIELDSET' ? group.querySelector('legend') : null;
            groups.set(group, text(group.getAttribute('aria-label'), LIMIT.near) || referenced(group, 'aria-labelledby') || (legend ? plain(legend, LIMIT.near) : ''));
        }
        return groups.get(group);
    }

    /* The last visible texts before a field, nearest last, one per line. Text that belongs to
       another field's <label> is left out. Text drawn over the previous field (a floating
       label written after its input) names that field instead. */
    function nearby(el, near, field, previous) {
        const out = [];
        const labelled = field.label || field.ariaLabel || field.labelledBy;
        const previousNamed = !previous || previous.label || previous.ariaLabel || previous.labelledBy;
        if (labelled && previousNamed) return '';
        for (const {parent, value} of near) {
            if (!parent || !parent.closest || (parent.checkVisibility && !parent.checkVisibility())) continue;
            const label = parent.closest('label');
            if (label && label.control && label.control !== el) continue;
            if (!previousNamed) {
                const r = parent.getBoundingClientRect(), b = previous.rect, x = r.left + Math.min(r.width, 40) / 2, y = r.top + r.height / 2;
                if (x > b.x && x < b.x + b.width && y > b.y && y < b.y + b.height) { previous.labelledBy = value; continue; }
            }
            out.push(value);
        }
        return labelled ? '' : out.join('\n').slice(-LIMIT.near * 2);
    }

    const buttonText = el => text(el.textContent || el.value || el.getAttribute('aria-label'), 40);
    const buttonTexts = buttons => text(buttons.slice(0, 3).map(b => buttonText(b.el)).join(' '), LIMIT.near);

    /* What a form calls itself: id, name, the path it posts to (no query) and its submit
       buttons. Tells a sign-up form from a sign-in form. */
    function formHints(forms, buttons) {
        return Array.from(forms.keys()).map(form => {
            let path = '';
            try { path = new URL(form.getAttribute('action') || '', location.href).pathname.slice(-80); } catch (e) { path = ''; }
            if (!form.getAttribute('action')) path = '';
            return text([form.getAttribute('id') || '', form.getAttribute('name') || '', path, buttonTexts(buttons.filter(b => b.el.form === form))].join(' '), LIMIT.near * 2);
        });
    }

    /* Rendered text, what is on screen first, so a short account chip ("Signed in as …", an
       e-mail on a chooser button) survives the length limit on long pages. Accessible names
       (aria-label, title) count as text: chips often show only a name and carry the address
       there. Open shadow roots are read in place. Facts only; Swift decides what it proves. */
    function pageText() {
        if (!document.body) return '';
        const shown = [], rest = [];
        const skip = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
        const inView = el => {
            const r = el.getBoundingClientRect();
            return r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth;
        };
        // Separate budgets: long text below the fold must not use up the room of what is shown.
        let shownRoom = LIMIT.page, restRoom = LIMIT.page, nodes = 0;
        const add = (el, value) => {
            if (shownRoom > 0 && inView(el)) { shown.push(value); shownRoom -= value.length; }
            else if (restRoom > 0) { rest.push(value); restRoom -= value.length; }
        };
        (function each(root, depth) {
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT,
                {acceptNode: node => node.nodeType === 1 && skip.has(node.tagName) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT});
            for (let node = walker.nextNode(); node && shownRoom > 0 && nodes < LIMIT.nodes; node = walker.nextNode()) {
                nodes++;
                if (node.nodeType === 1) {
                    const name = text(node.getAttribute('aria-label') || node.getAttribute('title'));
                    if (name && node.getClientRects().length) add(node, name);
                    if (node.shadowRoot && depth < 8) each(node.shadowRoot, depth + 1);
                    continue;
                }
                const parent = node.parentElement;
                const value = text(node.nodeValue);
                if (!value || !parent || !parent.getClientRects().length) continue;
                if (getComputedStyle(parent).visibility !== 'visible') continue;
                add(parent, value);
            }
        })(document.body, 0);
        return text(shown.concat(rest).join(' '), LIMIT.page);
    }

    /* The element of this snapshot, if it is still the same element in the same role and
       passes the complete visibility rule right now. */
    function recheck(index, needsInput) {
        const entry = Number.isInteger(index) ? elements[index] : null;
        if (!entry) return null;
        const el = entry.el;
        if (!el.isConnected || el.ownerDocument !== document || identity(el) !== entry.identity || (el.form || null) !== (entry.form || null)) return null;
        if (el.disabled || (needsInput && el.readOnly)) return null;
        return visibleNow(el) ? el : null;
    }

    function setValue(el, value) {
        const proto = el.tagName === 'SELECT' ? HTMLSelectElement.prototype : el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        // The native setter reaches frameworks that wrap the value property (React, Vue).
        Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value);
        // composed: the browser's own input events cross shadow roots, and apps that listen
        // outside the component (on its host or the document) miss a value set without it.
        el.dispatchEvent(new Event('input', {bubbles: true, composed: true}));
        el.dispatchEvent(new Event('change', {bubbles: true, composed: true}));
    }

    function writable(a) {
        const el = a && typeof a.value === 'string' ? recheck(a.element, true) : null;
        if (!el) return null;
        if (el.tagName === 'SELECT' && !Array.from(el.options).some(o => o.value === a.value)) return null;
        return el;
    }

    function fill(message) {
        const list = Array.isArray(message.assignments) ? message.assignments : [];
        // Nothing is written unless every target passes now.
        for (const a of list) if (!writable(a)) return {status: 'gone'};
        // Passwords last: events fired by earlier writes cannot redirect a password. Each
        // target is checked again right before its write; on any change the fill stops.
        const ordered = list.filter(a => elements[a.element].el.type !== 'password')
            .concat(list.filter(a => elements[a.element].el.type === 'password'));
        const applied = [];
        for (const a of ordered) {
            const el = writable(a);
            if (!el) return {status: 'changed', applied};
            setValue(el, a.value);
            applied.push(a.element);
        }
        return {status: 'ok', applied};
    }

    function press(message) {
        const el = recheck(message.element, false);
        if (!el) return {status: 'gone'};
        el.click();
        return {status: 'ok', applied: [message.element]};
    }

    function readLogin(message) {
        const list = Array.isArray(message.elements) ? message.elements : [];
        const values = [];
        for (const index of list) {
            const el = recheck(index, false);
            if (!el || el.tagName !== 'INPUT') return {status: 'gone'};
            values.push(String(el.value || ''));
        }
        return {status: 'ok', values};
    }

    safari.self.addEventListener('message', event => {
        const message = event.message || {};
        const id = typeof message.id === 'string' && message.id.length <= 64 ? message.id : null;
        if (!id) return;
        const answer = body => safari.extension.dispatchMessage('prizm.reply', Object.assign({id, isTop}, body));
        try {
            if (event.name === 'prizm.snapshot') {
                answer({status: 'ok', snapshot: snapshot({controls: message.controls === true && isTop, pageText: message.pageText === true && isTop})});
                return;
            }
            if (event.name === 'prizm.ping') { if (isTop) answer({status: 'ok'}); return; }
            if (!['prizm.fill', 'prizm.press', 'prizm.readLogin'].includes(event.name)) return;
            // Commands name a document; every other frame stays silent.
            if (!token || message.document !== token) return;
            if (message.sequence !== sequence) { answer({status: 'stale'}); return; }
            if (event.name === 'prizm.fill') { answer(fill(message)); return; }
            // Pressing and reading are top-frame only.
            if (!isTop) { answer({status: 'invalid'}); return; }
            answer(event.name === 'prizm.press' ? press(message) : readLogin(message));
        } catch (e) {
            answer({status: 'invalid'});
        }
    });
})();
