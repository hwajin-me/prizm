// Run with node --test VaultPassiOS/Tests/PopupTests.cjs. No browser or vault required.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const resources = path.join(__dirname, '../SafariExtension/Resources');
const html = fs.readFileSync(path.join(resources, 'popup.html'), 'utf8');
const script = fs.readFileSync(path.join(resources, 'popup.js'), 'utf8');

async function popup(fixtures) {
    const node = () => ({
        value: '', dataset: {}, children: [], setAttribute() {}, focus() { this.focused = true; },
        append(child) { this.children.push(child); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(event, action) { this[event] = action; }
    });
    const ui = Object.fromEntries([...html.matchAll(/id="(.*?)"/g)].map(m => [m[1], node()]));
    const items = fixtures ?? Array.from({length: 51}, (_, i) => ({name: 'Example ' + i, matched: true}));
    const document = {body: node(), getElementById: id => ui[id], querySelectorAll: () => [], createElement: node};
    const browser = {
        i18n: {getMessage: key => key},
        tabs: {query: async () => [{id: 1, url: 'https://example.org'}]},
        runtime: {sendNativeMessage: async (_, msg) => msg.action === 'lock' ? {status: 'locked'} : {items}}
    };
    vm.runInNewContext(script, {document, browser, URL, setTimeout, clearTimeout, console});
    await new Promise(resolve => setImmediate(resolve));
    return ui;
}

test('more results are reachable and filtering resets the page', async () => {
    const ui = await popup();
    assert.equal(ui.items.children.length, 50);
    assert.equal(ui.more.hidden, false);
    ui.more.click();
    assert.equal(ui.items.children.length, 51);
    assert.ok(ui.items.children[50].focused);
    assert.equal(ui.more.hidden, true);
    ui.search.value = 'Example 50';
    ui.search.input();
    assert.equal(ui.items.children.length, 1);
    ui.search.value = '';
    ui.search.input();
    assert.equal(ui.items.children.length, 50);
});
test('locking clears the old filter before reopening', async () => {
    const ui = await popup();
    ui.search.value = 'missing';
    ui.search.input();
    await ui.lock.click();
    assert.equal(ui.search.value, '');
    await ui.unlock.click();
    assert.equal(ui.items.children.length, 50);
});

test('a search miss offers a different hint from a site with no logins', async () => {
    const ui = await popup();
    ui.search.value = 'not-found';
    ui.search.input();
    assert.equal(ui.status.textContent, 'noSearchResults');
    ui.search.value = '';
    ui.search.input();
    assert.equal(ui.status.textContent, '');
});

test('more results keep existing rows mounted', async () => {
    const ui = await popup();
    const first = ui.items.children[0];
    ui.more.click();
    assert.equal(ui.items.children[0], first);
});

test('paging a 10,000-login search only visits the next page', async () => {
    let reads = 0;
    const items = Array.from({length: 10000}, (_, i) => ({
        name: 'Example ' + i, matched: true,
        get username() { reads++; return 'fixture'; }
    }));
    const ui = await popup(items);
    ui.search.value = 'example';
    ui.search.input();
    reads = 0;
    ui.more.click();
    assert.equal(ui.items.children.length, 100);
    assert.ok(reads <= 50, 'at most one username read per new row');
    assert.equal(ui.items.children[99].children[1].textContent, 'fixture');
});

test('searching for undefined does not match an absent username', async () => {
    const ui = await popup([{name: 'Example', matched: true}]);
    ui.search.value = 'undefined';
    ui.search.input();
    assert.equal(ui.items.children.length, 0);
});
