'use strict';
const $ = id => document.getElementById(id);
const text = key => browser.i18n.getMessage(key) || key;
let rows = [];
let working = false;
const status = key => { $('status').textContent = key ? text(key) : ''; };
async function current() {
    const [tab] = await browser.tabs.query({active: true, currentWindow: true});
    const url = new URL(tab.url);
    if (url.protocol !== 'https:' || url.username || url.password) throw Error('invalid');
    return {tab: tab.id, url: tab.url, origin: url.origin};
}
async function native(action, tab, extra = {}) {
    return browser.runtime.sendNativeMessage('us.myong.vaultpass', {action, tab: tab.tab, url: tab.url, ...extra});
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
function render() {
    const query = $('search').value.trim().toLocaleLowerCase();
    const shown = rows.filter(row => query
        ? `${row.name} ${row.username}`.toLocaleLowerCase().includes(query) : row.matched).slice(0, 50);
    $('items').replaceChildren(...shown.map(row => {
        const item = element('li');
        item.append(element('p', 'name', row.name));
        if (row.username) item.append(element('p', 'detail', row.username));
        if (row.refused || !row.matched) {
            item.append(element('p', 'detail', text(row.refused || 'otherSite')));
            return item;
        }
        const actions = element('div', 'actions');
        for (const action of ['fill', 'code']) {
            const button = element('button', '', text(action));
            button.setAttribute('aria-label', `${text(action)}: ${row.name}`);
            button.addEventListener('click', () => run(action, row.id));
            actions.append(button);
        }
        item.append(actions);
        return item;
    }));
    if (document.body.dataset.state === 'unlocked' && !shown.length) status('empty');
}
/** Filling keeps the list on screen; only a listing or a lost session changes what is shown. */
function show(reply) {
    if (reply.items) { rows = reply.items; document.body.dataset.state = 'unlocked'; }
    else if (['locked', 'openApp'].includes(reply.status)) { rows = []; document.body.dataset.state = 'locked'; }
    status(reply.status);
    render();
}
async function run(action, item) {
    if (working) return;
    working = true;
    try {
        const tab = await current();
        if (['list', 'unlock'].includes(action)) {
            const installed = await browser.scripting.executeScript({target: {tabId: tab.tab, frameIds: [0]}, func: () => globalThis.__vaultpassBridge === true});
            if (!installed[0]?.result) await browser.scripting.executeScript({target: {tabId: tab.tab, frameIds: [0]}, files: ['bridge.js', 'vaultpass-page.js']});
        }
        let reply = await native(action, tab, item ? {item} : {});
        if (reply.status === 'step') {
            // Top frame only: no cross-origin iframe access or arbitrary page-provided frame IDs.
            await unchanged(tab);
            const installed = await browser.scripting.executeScript({target: {tabId: tab.tab, frameIds: [0]}, func: () => globalThis.__vaultpassBridge === true});
            if (!installed[0]?.result) await browser.scripting.executeScript({target: {tabId: tab.tab, frameIds: [0]}, files: ['bridge.js', 'vaultpass-page.js']});
            const page = await browser.tabs.sendMessage(tab.tab, {name: reply.name, payload: reply.payload}, {frameId: 0});
            reply = await native('step', await unchanged(tab), {session: reply.session, reply: page});
            if (reply.status === 'deliver') {
                await unchanged(tab);
                const payload = reply.payload;
                reply = null;
                try {
                    const result = await browser.tabs.sendMessage(tab.tab, {name: 'vaultpass.fill', payload}, {frameId: 0});
                    status(result.status === 'ok' ? 'ok' : 'expired');
                } finally { for (const key of Object.keys(payload)) delete payload[key]; }
                return;
            }
        }
        show(reply);
    } catch (error) {
        const known = ['invalid', 'expired'].includes(error.message);
        // Without a usable page there is nothing to unlock for.
        if (document.body.dataset.state === 'loading' && error.message !== 'invalid') document.body.dataset.state = 'locked';
        status(known ? error.message : 'unavailable');
    }
    finally { working = false; }
}
for (const el of document.querySelectorAll('[data-text]')) el.textContent = text(el.dataset.text);
$('search').placeholder = text('search'); $('search').setAttribute('aria-label', text('search'));
$('search').addEventListener('input', () => { status(''); render(); });
$('unlock').addEventListener('click', () => run('unlock'));
$('lock').addEventListener('click', () => run('lock'));
run('list');
