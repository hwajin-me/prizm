'use strict';
const $ = id => document.getElementById(id);
const text = key => browser.i18n.getMessage(key) || key;
let rows = [];
let matches = [];
// Cache only queried rows. Replacing the native listing or locking drops the index.
let searchIndex = new WeakMap();
function searchableText(row) {
    let text = searchIndex.get(row);
    if (text === undefined) {
        text = `${row.name ?? ''} ${row.username ?? ''}`.toLocaleLowerCase();
        searchIndex.set(row, text);
    }
    return text;
}
const pageSize = 50;
let limit = pageSize;
let working = false;
let lockEpoch = 0;
let pendingLocks = 0;
const status = key => { $('status').textContent = key ? text(key) : ''; };
async function current() {
    let tab;
    try { [tab] = await bounded(browser.tabs.query({active: true, currentWindow: true})); }
    catch { throw Error('invalid'); }
    if (!Number.isInteger(tab?.id) || tab.id < 0) throw Error('invalid');
    // No tab, no URL (an internal Safari page) or an unparsable one: the page is unusable, not the connection.
    let url;
    try { url = new URL(tab?.url); } catch { throw Error('invalid'); }
    if (url.protocol !== 'https:' || url.username || url.password) throw Error('invalid');
    return {tab: tab.id, url: tab.url, origin: url.origin};
}
/** Page-side calls get a deadline too: a bridge that never answers must not keep `working` set. */
async function bounded(promise, ms = 10000) {
    let timer;
    try {
        return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(Error('expired')), ms); })]);
    } finally { clearTimeout(timer); }
}
async function native(action, tab, extra = {}) {
    let timer;
    try {
        const response = await Promise.race([
            browser.runtime.sendNativeMessage('us.myong.vaultpass', action === 'lock' ? {action} : {action, tab: tab.tab, url: tab.url, ...extra}),
            new Promise((_, reject) => { timer = setTimeout(() => reject(Error('nativeTimeout')), action === 'unlock' ? 75000 : 25000); })
        ]);
        if (!response || (typeof response.status !== 'string' && !Array.isArray(response.items))) throw Error('nativeConnection');
        return response;
    } catch (error) {
        throw Error(error?.message === 'nativeTimeout' ? 'nativeTimeout' : 'nativeConnection');
    } finally { clearTimeout(timer); }
}
async function unchanged(original) {
    const now = await current();
    if (now.tab !== original.tab || now.origin !== original.origin) throw Error('expired');
    return now;
}
const element = (tag, className, value) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (value) node.textContent = value;
    return node;
};
/** Logins for this site first; the rest appear only while searching and cannot be filled here. */
function render(appendPage = false) {
    if (document.body.dataset.state === 'locked') {
        searchIndex = new WeakMap();
        $('search').value = '';
        limit = pageSize;
    }
    const query = $('search').value.trim().toLocaleLowerCase();
    const list = $('items');
    // Only the More button may reuse results. Input, lock and native replies replace them.
    if (!appendPage) {
        matches = rows.filter(row => query
            ? searchableText(row).includes(query) : row.matched);
        list.replaceChildren();
    }
    $('more').hidden = matches.length <= limit;
    for (const row of matches.slice(list.children.length, limit)) {
        const item = element('li');
        list.append(item);
        item.append(element('p', 'name', row.name));
        const username = row.username;
        if (username) item.append(element('p', 'detail', username));
        if (row.refused || !row.matched) {
            item.append(element('p', 'detail', text(row.refused || 'otherSite')));
            continue;
        }
        const actions = element('div', 'actions');
        for (const action of ['fill', 'code']) {
            const button = element('button', '', text(action));
            button.setAttribute('aria-label', `${text(action)}: ${row.name}`);
            button.addEventListener('click', () => run(action, row.id));
            actions.append(button);
        }
        item.append(actions);
    }
    if (document.body.dataset.state === 'unlocked' && !matches.length) {
        status(query ? 'noSearchResults' : 'empty');
    }
}
/** Filling keeps the list on screen; only a listing or a lost session changes what is shown. */
function show(reply) {
    if (reply.items) { searchIndex = new WeakMap(); rows = reply.items; document.body.dataset.state = 'unlocked'; }
    else if (['locked', 'openApp'].includes(reply.status) || document.body.dataset.state === 'loading') { rows = []; document.body.dataset.state = 'locked'; }
    status(reply.reason?.replaceAll('-', '_') || (reply.status === 'locked' ? '' : reply.status));
    // A status-only reply must not discard keyboard focus or rebuild paginated rows.
    if (reply.items || document.body.dataset.state === 'locked') render();
}
async function run(action, item) {
    if (pendingLocks && ['unlock', 'list'].includes(action)) { status('busy'); return; }
    if (working && action !== 'lock') return;
    if (action === 'lock') {
        pendingLocks++;
        lockEpoch++;
        rows = [];
        document.body.dataset.state = 'locked';
        render();
    }
    const epoch = lockEpoch;
    // Lock supersedes the previous operation, even if its native reply is still pending.
    working = true;
    try {
        if (action === 'lock') {
            // Lock never depends on the page: send it without a tab so it works on any page.
            const reply = await native('lock', {}, {});
            if (epoch === lockEpoch) show(reply);
            return;
        }
        const tab = await current();
        $('unlock').disabled = false;
        if (epoch !== lockEpoch) return;
        let reply;
        try {
            reply = await native(action, tab, item ? {item} : {});
        } catch (error) {
            // A cold extension can disconnect before its first reply. Only retry the read.
            if (action !== 'list' || error.message !== 'nativeConnection' || epoch !== lockEpoch) throw error;
            await new Promise(resolve => setTimeout(resolve, 250));
            if (epoch !== lockEpoch) return;
            const checked = await unchanged(tab);
            if (epoch !== lockEpoch) return;
            reply = await native('list', checked);
        }
        if (epoch !== lockEpoch) return;
        if (reply.status === 'step') {
            // Top frame only: no cross-origin iframe access or arbitrary page-provided frame IDs.
            await unchanged(tab);
            if (epoch !== lockEpoch) return;
            const installed = await bounded(browser.scripting.executeScript({target: {tabId: tab.tab, frameIds: [0]}, func: () => globalThis.__vaultpassBridge === true}));
            if (epoch !== lockEpoch) return;
            if (!installed[0]?.result) {
                await bounded(browser.scripting.executeScript({target: {tabId: tab.tab, frameIds: [0]}, files: ['bridge.js', 'vaultpass-page.js']}));
                if (epoch !== lockEpoch) return;
            }
            const page = await bounded(browser.tabs.sendMessage(tab.tab, {name: reply.name, payload: reply.payload}, {frameId: 0}));
            if (epoch !== lockEpoch) return;
            const checkedTab = await unchanged(tab);
            if (epoch !== lockEpoch) return;
            reply = await native('step', checkedTab, {session: reply.session, reply: page});
            if (epoch !== lockEpoch) return;
            if (reply.status === 'deliver') {
                await unchanged(tab);
                if (epoch !== lockEpoch) return;
                const payload = reply.payload;
                reply = null;
                try {
                    const result = await bounded(browser.tabs.sendMessage(tab.tab, {name: 'vaultpass.fill', payload}, {frameId: 0}));
                    if (epoch !== lockEpoch) return;
                    status(result?.status === 'ok' ? 'ok' : 'expired');
                } finally { for (const key of Object.keys(payload)) delete payload[key]; }
                return;
            }
        }
        if (epoch !== lockEpoch) return;
        show(reply);
    } catch (error) {
        if (epoch !== lockEpoch) return;
        const reason = ['invalid', 'expired', 'nativeTimeout', 'nativeConnection'].includes(error?.message) ? error.message : 'expired';
        // Without a usable page there is nothing to unlock for.
        if (reason === 'invalid') {
            rows = [];
            document.body.dataset.state = 'locked';
            $('unlock').disabled = true;
            render();
        } else if (document.body.dataset.state === 'loading') {
            document.body.dataset.state = 'locked';
            render();
        }
        console.warn('VaultPass request failed:', reason);
        status(reason);
    }
    finally {
        if (action === 'lock') pendingLocks--;
        if (epoch === lockEpoch) working = false;
    }
}
for (const el of document.querySelectorAll('[data-text]')) el.textContent = text(el.dataset.text);
$('search').placeholder = text('search'); $('search').setAttribute('aria-label', text('search'));
$('search').addEventListener('input', () => { limit = pageSize; status(''); render(); });
$('more').addEventListener('click', () => {
    const firstNew = limit;
    limit += pageSize;
    render(true);
    const next = $('items').children[firstNew];
    if (next) { next.tabIndex = -1; next.focus(); }
});
$('unlock').addEventListener('click', () => run('unlock'));
$('lock').addEventListener('click', () => run('lock'));
run('list');
