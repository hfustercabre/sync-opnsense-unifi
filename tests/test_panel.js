// Runs the script of src/panel/panel.html in node, on a small stand-in for the browser's page and with canned answers
// of the panel. test_panel.py starts it: node tests/test_panel.js src/panel/panel.html
"use strict";
const assert = require("node:assert"), fs = require("node:fs");
const src = fs.readFileSync(process.argv[2], "utf8").split("<script>")[1].split("</script>")[0];
const plain = html => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").replaceAll("&#39;", "'");
const NOW = Math.floor(Date.now() / 60000) * 60 + 10;     // not at a minute's end, when the page is drawn anew

function open(answers, protocol = "https:", kept = {}) {          // kept: what the browser has of an earlier visit; null: it can't be asked; false: it refuses to keep more
  const calls = [], handlers = {}, timers = [], sessions = [];
  const localStorage = {getItem: k => kept[k] ?? null, setItem(k, v) { kept[k] = String(v); }, removeItem(k) { delete kept[k]; }};
  let html = "", cache = {}, draws = 0, active = null, opened = [];
  const attr = (tag, name) => tag.match(new RegExp(`\\s${name}="([^"]*)"`))?.[1];
  function find(id) {                               // the part of the page with this id, its value as the page wrote it
    if (cache[id]) return cache[id];
    const i = html.indexOf(` id="${id}"`);
    if (i < 0) return null;
    const start = html.lastIndexOf("<", i), stop = html.indexOf(">", i), tag = html.slice(start, stop + 1);
    const part = {id, tag, value: attr(tag, "value") ?? "", checked: / checked/.test(tag), focus() { if (!/ disabled[ >]/.test(tag)) active = part; }, scrollIntoView() {},
      selectionStart: 0, selectionEnd: 0, setSelectionRange(a, b) { part.selectionStart = a; part.selectionEnd = b; },
      set innerHTML(v) { const at = html.indexOf(tag) + tag.length; html = html.slice(0, at) + v + html.slice(html.indexOf("</" + tag.match(/\w+/)[0], at)); }};
    if (tag.startsWith("<select")) {
      const options = html.slice(stop, html.indexOf("</select>", stop));
      part.value = (options.match(/value="([^"]*)" selected/) || options.match(/value="([^"]*)"/))[1];
    }
    return cache[id] = part;
  }
  const frame = {set innerHTML(v) { html = v; cache = {}; draws++; active = null; }, get innerHTML() { return html; }};
  const document = {hidden: false, body: null, get activeElement() { return active; }, getElementById: id => id === "frame" ? frame : find(id),
    querySelector(what) {
      if (what === "[aria-invalid=true]") return find(attr(html.match(/<[^>]* aria-invalid="true"[^>]*>/)?.[0] ?? "", "id") ?? "-");
      if (what === ".why") return html.includes('class="why"') ? {} : null;
      if (what === ".ask" && html.includes(' ask"')) return {remove() { html = html.replace(/<div class="[^"]* ask".*?<\/div><\/div>/s, ""); cache = {}; }};
      if (what === ".save") return {set outerHTML(v) { html = html.slice(0, html.indexOf('<div class="save">')) + v + "</section></div>"; }};
      return null;
    },
    querySelectorAll: () => opened.map(id => ({id})), addEventListener: (name, f) => { handlers[name] = f; }};
  const fetch = async (url, options) => {
    const what = url.slice("/api/".length), body = options.body && JSON.parse(options.body);
    calls.push([what, body]); sessions.push(options.headers?.["X-Panel-Session"]);
    if (body) assert.deepEqual([options.method, options.headers?.["Content-Type"]], ["POST", "application/json"]);
    let answer = typeof answers[what] === "function" ? answers[what](body) : answers[what] ?? {};
    if (answer === "down") throw new TypeError("no connection");
    answer = JSON.parse(JSON.stringify(answer));
    const status = answer.status || 200;
    return {ok: status < 400, status, json: async () => { if (answer === "no JSON" || answer.raw) throw new SyntaxError("no JSON"); return answer; }};
  };
  const names = {document, fetch, location: {protocol}, setTimeout: (f, ms) => timers.push([f, ms]),
    addEventListener: (name, f) => { handlers[name] = f; }, localStorage};
  if (kept === null) {                              // a browser that blocks it: already its name throws
    delete names.localStorage;
    Object.defineProperty(globalThis, "localStorage", {configurable: true, get() { throw new Error("SecurityError"); }});
  }
  new Function(...Object.keys(names), src)(...Object.values(names));
  const settle = async () => { for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r)); };
  const page = {
    answers, calls, sessions, kept, find, settle, sent: what => calls.filter(c => c[0] === what).map(c => c[1]),
    get html() { return html; }, get text() { return plain(html); }, get draws() { return draws; },
    document, get focused() { return active?.id; }, get takesTaps() { return !!frame.onclick; }, unfold(id) { opened = [id]; },
    async click(dataset) {                          // only what is on the page and can be clicked
      const [[key, value]] = Object.entries(dataset), tag = html.match(new RegExp(`<button[^>]* data-${key}="${value}"[^>]*>`))?.[0];
      assert.ok(tag && !/ disabled[ >]/.test(tag), `no button to click: ${key}=${value}`);
      handlers.click({target: {closest: sel => sel.includes(`[data-${key}]`) ? {dataset, id: attr(tag, "id")} : null}, preventDefault() {}}); await settle();
    },
    async byId(id) {                              // one of several buttons for the same page
      const tag = html.match(new RegExp(`<button[^>]* id="${id}"[^>]*>`))?.[0], [, key, value] = tag.match(/ data-(\w+)="([^"]*)"/);
      handlers.click({target: {closest: () => ({dataset: {[key]: value}, id})}, preventDefault() {}}); await settle();
    },
    async beside(inside = "-") {                   // a click on no button: in the part with this class, or on the empty page
      handlers.click({target: {closest: sel => sel === inside ? {} : null}, preventDefault() {}}); await settle();
    },
    async tap() { if (frame.onclick) await page.beside(); },     // on some phones: a click only where a part of the page takes clicks
    async press(label) {
      const found = html.match(new RegExp(`<button[^>]* data-do="([^"]*)"[^>]*>${label}</button>`));
      assert.ok(found, `no button: ${label}`);
      await page.click({do: found[1]});
    },
    async type(dataset, value, how = "input", more = {}) {        // only in what is on the page and can be filled in
      const [name, key] = Object.entries(dataset).map(([k, v]) => ["data-" + k, v])[0] ?? ["id", more.id];
      const tag = html.match(new RegExp(`<(?:input|select|textarea)[^>]* ${name}="${key}"[^>]*>`))?.[0];
      assert.ok(tag && !/ disabled[ >]/.test(tag), `no field to fill in: ${key}`);
      handlers[how]({target: {dataset, value, type: "text", tagName: "INPUT", ...more}}); await settle();
    },
    down(dataset) {                                 // a mouse or finger pressed on it: may it take the focus?
      let takes = true;
      handlers.mousedown({target: {closest: sel => Object.keys(dataset).some(k => sel.includes(`[data-${k}]`)) ? {dataset} : null}, preventDefault() { takes = false; }});
      return takes;
    },
    leave() { let asks = false; handlers.beforeunload({preventDefault() { asks = true; }}); return asks; },
    storage(change) { handlers.storage(change); },
    async timer() { const [f] = timers.shift(); f(); await settle(); },
    card(title) { return plain(html.split('<div class="job">').find(part => part.includes(`<b>${title}</b>`))); },
  };
  return settle().then(() => page);
}

// What the panel answers.
const change = {job: "names", text: "Halle"};
const run = (more = {}) => ({t: NOW - 60, took: 2, kind: "quiet", why: "", changes: [], more: 0, made: 0, limit: false, applied: true,
  planned: true, notes: [], jobs: ["vlans", "names", "wifi"], not_done: [], ...more});
const state = (last, more = {}) => ({screen: "panel", version: "1", now: NOW, running: "", paused: false, next: NOW + 300, problem: "",
  jobs: {vlans: true, names: true, aliases: false, joins: false, wifi: true}, apply: true, last, recent: [[NOW - 60, "quiet"]], rev: 1,
  only: ["vlans", "names", "aliases", "joins", "wifi"],
  minutes: 10, ...more});
const entries = {entries: []};
const panelWith = (last, more, entries = []) => open({state: state(last, more), history: {entries}});
const unifi = {url: "https://u", certificate: "", site: "default", sites: [["default", "Default"], ["halle", "Halle"]], reads_names: true,
  key: true, admin: false};
const setup = more => ({screen: "setup", version: "1", minutes: 10, setup: {
  opnsense: {url: "https://o", certificate: "", cards: [{id: "igb1", text: "igb1", on: true, vlans: []}]}, unifi: {...unifi}, ...more}});
const jobs = {vlans: true, names: true, aliases: false, parents: ["igb1"]};
const fields = [{name: "Runs", fields: [
  {key: "run.apply", label: "Make changes", help: "", kind: "bool", choices: [], value: true},
  {key: "unifi.api_key", label: "Key", help: "", kind: "secret", choices: [], set: true},
  {key: "unifi.site", label: "Site", help: "", kind: "text", choices: [], value: "default"}]}];

const tick = {type: "checkbox", checked: true}, untick = {type: "checkbox", checked: false};
const NO_NAMES = {unifi: {...unifi, reads_names: false}};
const HOSTILE = '<img src=x onerror="alert(1)">';

const CASES = {
  async "a sign-in is kept by the browser, sent with every request, and gone after signing out"() {
    for (const kept of [{}, null, false]) {
      const answers = {state: {screen: "signin", new: false}, history: entries,
        signin() { answers.state = state(run()); return {session: "a-b_C"}; }};
      const page = await open(answers, "https:", kept);
      assert.deepEqual(page.sessions, [undefined]);
      await page.type({v: "password"}, "p".repeat(12));
      await page.press("Sign in");
      assert.deepEqual(page.sessions.slice(1), [undefined, "a-b_C", "a-b_C"]);       // the sign-in, then state and history
      if (kept) assert.deepEqual(kept, {panel: "a-b_C"});
      answers.state = {screen: "signin", new: false};
      await page.press("Sign out");
      assert.deepEqual(page.sessions.slice(-2), ["a-b_C", undefined]);
      if (kept) assert.deepEqual(kept, {});
    }
    {
      const answers = {state: {screen: "signin"}, history: entries, signin() { answers.state = state(run()); return {session: "abc"}; }};
      const page = await open(answers, "https:", Object.freeze({panel: "old"}));       // keeps what it has, and no more
      await page.type({v: "password"}, "p".repeat(12));
      await page.press("Sign in");
      assert.deepEqual(page.sessions.slice(1), ["old", "abc", "abc"]);
    }
    const back = await open({state: state(run()), history: entries}, "https:", {panel: "abc"});
    assert.deepEqual(back.sessions, ["abc", "abc"]);
    for (const other of ["schl\u00fcssel \u2713", "a\nb"]) {        // left there by something else: in a header it would stop every request
      const page = await open({state: {screen: "signin"}}, "https:", {panel: other});
      assert.deepEqual(page.sessions, [undefined]);
    }
  },
  async "signing out in one tab signs the other out too"() {
    const kept = {}, tabs = [];
    for (const session of ["one", "two"]) {
      const answers = {state: {screen: "signin"}, history: entries, signin() { answers.state = state(run()); return {session}; }};
      tabs.push(await open(answers, "https:", kept));
    }
    for (const tab of tabs) { await tab.type({v: "password"}, "p"); await tab.press("Sign in"); }
    tabs[0].answers.settings = {groups: fields};
    await tabs[0].click({tab: "adv"});
    await tabs[0].type({key: "unifi.site"}, "halle");
    tabs[0].answers.check = {status: 400, error: "Refused.", field: ""};
    await tabs[0].press("Check changes");
    assert.match(tabs[0].text, /Refused/);
    for (const other of [{key: "panel", newValue: "three"}, {key: "x", newValue: null}]) tabs[0].storage(other);
    assert.match(tabs[0].text, /1 setting not saved yet/);
    await tabs[1].press("Sign out");
    tabs[0].storage({key: "panel", newValue: null});            // the browser tells the other tabs
    assert.match(tabs[0].text, /No unsaved changes/);           // what was typed is for nobody else
    assert.doesNotMatch(tabs[0].text, /Refused/);
    tabs[0].answers.state = {screen: "signin"};
    await tabs[0].timer();
    assert.equal(tabs[0].sessions.at(-1), undefined);
    assert.match(tabs[0].text, /Sign in/);
  },
  async "signing out forgets what was typed, also when the panel stops answering"() {
    const page = await panelWith(run());
    page.answers.settings = {groups: fields};
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    page.answers.state = "down";
    await page.press("Sign out");
    assert.match(page.text, /No unsaved changes/);
  },
  async "signing out once the sign-in has ended forgets what was typed too, and one that fails keeps it"() {
    const page = await panelWith(run());
    page.kept.panel = "abc";
    page.answers.settings = {groups: fields};
    page.answers.signin = () => { page.answers.state = state(run()); return {session: "abc"}; };
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    page.answers.signout = () => { page.answers.state = {screen: "signin"}; return {status: 401, error: "Sign in first."}; };
    await page.press("Sign out");
    assert.match(page.text, /Sign in/);
    assert.deepEqual(page.kept, {});
    await page.type({v: "password"}, "p");
    await page.press("Sign in");
    await page.click({tab: "adv"});
    assert.match(page.text, /No unsaved changes/);
    page.answers.signout = {status: 500, error: "No space left on device"};      // not signed out
    await page.type({key: "unifi.site"}, "halle");
    await page.press("Sign out");
    assert.match(page.text, /1 setting not saved yet/);
    assert.match(page.text, /No space left on device/);
    assert.deepEqual(page.kept, {panel: "abc"});
  },
  async "a check or save that ends after another tab signed out shows nothing"() {
    const page = await panelWith(run());
    page.answers.settings = {groups: fields};
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    page.answers.check = () => { page.storage({key: "panel", newValue: null}); return run(); };
    await page.press("Check changes");
    assert.match(page.text, /No unsaved changes/);
    assert.doesNotMatch(page.text, /Save/);
    for (const [does, button] of [["check", "Check changes"], ["save", "Save"]]) {
      await page.type({key: "unifi.site"}, "halle");
      page.answers.check = run();
      if (does === "save") await page.press("Check changes");
      page.answers[does] = () => { page.storage({key: "panel", newValue: null}); return {status: 400, error: "Refused.", field: "unifi.site"}; };
      await page.press(button);
      assert.match(page.text, /No unsaved changes/);
      assert.doesNotMatch(page.text, /Refused/);
    }
    await page.type({key: "unifi.site"}, "halle");
    page.answers.check = {status: 400, error: "Refused.", field: "unifi.site"};
    await page.press("Check changes");
    assert.match(page.text, /Refused/);             // the next one is shown again
    page.answers.check = () => {
      page.storage({key: "panel", newValue: null});
      page.answers.state = {screen: "signin"};
      return {status: 401, error: "Sign in first."};
    };
    await page.press("Check changes");
    assert.match(page.text, /Forgot it/);           // at once, not at the next look
    page.answers.signin = () => { page.storage({key: "panel", newValue: null}); return {status: 403, error: "Wrong password.", field: "password"}; };
    await page.type({v: "password"}, "p");
    await page.press("Sign in");
    assert.match(page.text, /Wrong password/);      // nothing of who signed out
    const steps = await open({state: setup(), "setup/site"() { steps.storage({key: "panel", newValue: null}); return {status: 400, error: "No Site Admin"}; }});
    await steps.click({do: "back"});
    steps.find("site").value = "halle";
    await steps.click({do: "next"});
    assert.equal(steps.sent("setup/site").length, 1);
    assert.doesNotMatch(steps.text, /No Site Admin/);
  },
  async "a refusal after another tab signed out leaves the group that is open"() {
    const page = await panelWith(run());
    page.answers.settings = {groups: [...fields, {name: "Limits", fields: [{key: ".max_changes", label: "Most changes", help: "", kind: "number", choices: [], value: 5}]}]};
    await page.click({tab: "adv"});
    for (const out of [false, true]) {
      await page.click({group: "0"});
      await page.type({key: "unifi.site"}, "halle");
      page.answers.check = () => {
        page.click({group: "1"});
        if (out) page.storage({key: "panel", newValue: null});
        return {status: 400, error: "Refused.", field: "unifi.site"};
      };
      await page.press("Check changes");
      assert.match(page.text, out ? /Most changes.*No unsaved changes/ : /Refused/);
      assert.doesNotMatch(page.text, out ? /Refused/ : /Most changes/);
    }
  },
  async "the site picked in the setup is sent"() {
    const answers = {state: setup(), "setup/site"({site}) { answers.state.setup.unifi.site = site; return {}; }};
    const page = await open(answers);
    await page.click({do: "back"});                 // it starts at the first step not answered
    page.find("site").value = "halle";
    await page.click({do: "next"});
    assert.deepEqual(page.sent("setup/site"), [{site: "halle"}]);
    assert.match(page.text, /Step 3 of 5/);
  },
  async "Back leaves a change of a connection as it was"() {
    const page = await open({state: setup()});
    await page.click({do: "back"});
    await page.click({do: "redo-unifi"});
    assert.ok(page.find("f-unifi_url"));
    await page.click({do: "back"});
    assert.ok(page.find("site"));
    await page.click({do: "back"});
    await page.click({do: "redo-opn"});
    assert.ok(page.find("f-opnsense_url"));
    await page.click({do: "back"});
    assert.ok(!page.find("f-opnsense_url"));
    assert.match(page.text, /Step 1 of 5/);
  },
  async "Back leaves a change of an alert address as it was, unless something is typed"() {
    const page = await open({state: setup({jobs, alerts: {ntfy: true, token: true, joins: true, hc: false}})});
    await page.click({do: "back"});
    await page.click({open: "alerts.ntfy_url"});
    await page.click({do: "back"});
    await page.click({do: "jobs"});
    assert.ok(!page.find("f-alerts_ntfy_url"));
    await page.click({do: "alerts"});
    assert.deepEqual(page.sent("setup/alerts"), [{joins: true, hc: ""}]);
    await page.click({do: "back"});
    await page.click({open: "alerts.ntfy_url"});
    await page.type({v: "alerts.ntfy_url"}, "u");
    await page.click({do: "back"});
    await page.click({do: "jobs"});
    assert.equal(page.find("f-alerts_ntfy_url").value, "u");
    await page.click({do: "alerts"});               // the token stays open with it, and goes along
    assert.deepEqual(page.sent("setup/alerts")[1], {joins: true, ntfy: "u", token: "", hc: ""});
  },
  async "an error is gone once the connection is changed"() {
    const answers = {state: setup(), "setup/site": {status: 400, error: "No Site Admin"}};
    const page = await open(answers);
    await page.click({do: "back"});
    page.find("site").value = "halle";
    await page.click({do: "next"});
    assert.match(page.text, /No Site Admin/);
    await page.click({do: "redo-unifi"});
    assert.doesNotMatch(page.text, /No Site Admin/);
    await page.click({do: "back"});
    answers["setup/unifi"] = {status: 400, error: "Wrong"};
    await page.click({do: "redo-unifi"});
    await page.click({do: "try-unifi"});
    assert.match(page.text, /Wrong/);
    await page.click({do: "mode"});
    assert.doesNotMatch(page.text, /Wrong/);
    await page.click({do: "try-unifi"});
    assert.match(page.text, /Wrong/);
    await page.click({do: "back"});
    assert.doesNotMatch(page.text, /Wrong/);
    await page.click({do: "back"});
    await page.click({do: "redo-opn"});
    answers["setup/opnsense"] = {status: 400, error: "Refused"};
    await page.click({do: "try-opn"});
    assert.match(page.text, /Refused/);
    await page.click({do: "back"});
    assert.doesNotMatch(page.text, /Refused/);
    const what = await open({state: setup(), "setup/jobs": {status: 400, error: "Pick the card", field: "parents"}});
    await what.click({do: "jobs"});
    assert.match(what.text, /Pick the card/);
    await what.type({pick: "names"}, "", "change", untick);
    assert.doesNotMatch(what.text, /Pick the card/);
  },
  async "new devices are ticked once a local admin can read names"() {
    const answers = {state: setup({...NO_NAMES, jobs, alerts: {ntfy: true, token: false, joins: false, hc: false}}),
      "setup/unifi"() { answers.state = setup({unifi: {...unifi, admin: true}, jobs, alerts: {ntfy: true, token: false, joins: false, hc: false}}); return {}; }};
    const page = await open(answers);
    await page.click({do: "back"});
    assert.ok(!page.find("f-joins").checked);
    assert.match(page.find("f-joins").tag, / disabled/);
    assert.match(page.text, /New devices also need a local admin/);
    await page.click({do: "back"});
    await page.click({do: "back"});
    await page.click({do: "redo-unifi"});
    await page.click({do: "try-unifi"});
    await page.click({do: "next"});
    await page.click({do: "jobs"});
    assert.ok(page.find("f-joins").checked);
    await page.click({do: "back"});                 // another site: still not unticked by anyone
    await page.click({do: "back"});
    page.find("site").value = "halle";
    await page.click({do: "next"});
    await page.click({do: "jobs"});
    assert.ok(page.find("f-joins").checked);
  },
  async "names are ticked where a local admin or another site can read them before that step was shown"() {
    const reads = more => ({unifi: {...unifi, ...more}});
    const answers = {state: setup({unifi: undefined}), "setup/unifi"({user}) { answers.state = setup(user ? reads({key: false, admin: true}) : NO_NAMES); return {}; },
      "setup/site"({site}) { answers.state = setup(reads({site})); return {}; }};
    const page = await open(answers);
    await page.click({do: "try-unifi"});
    page.find("site").value = "halle";
    await page.click({do: "next"});
    assert.ok(page.find("f-names").checked);
    answers.state = setup({unifi: undefined});
    const other = await open(answers);
    await other.click({do: "try-unifi"});
    await other.click({do: "redo-unifi"});
    await other.click({do: "mode"});
    await other.type({v: "unifi.username"}, "u");
    await other.click({do: "try-unifi"});
    await other.click({do: "next"});
    assert.ok(other.find("f-names").checked);
  },
  async "only the cards OPNsense picked are ticked"() {
    const cards = [{id: "igb1", text: "igb1", on: true, vlans: []}, {id: "igb2", text: "igb2", on: false, vlans: []}];
    const page = await open({state: setup({opnsense: {url: "https://o", certificate: "", cards}})});
    assert.deepEqual(["igb1", "igb2"].map(c => page.find("f-card_" + c).checked), [true, false]);
    await page.click({do: "jobs"});
    assert.deepEqual(page.sent("setup/jobs")[0].parents, ["igb1"]);
    const picked = await open({state: setup({opnsense: {url: "https://o", certificate: "", cards}, jobs: {...jobs, parents: ["igb2"]}, alerts: {}})});
    await picked.click({do: "back"});
    await picked.click({do: "back"});
    assert.deepEqual(["igb1", "igb2"].map(c => picked.find("f-card_" + c).checked), [false, true]);
  },
  async "what a certificate is said to be"() {
    for (const [certificate, said] of [["", /Certificate Valid/], ["self-signed", /Certificate Not checked/], ["no https", /Certificate None/]]) {
      const page = await open({state: setup({unifi: {...unifi, certificate}})});
      await page.click({do: "back"});
      assert.match(page.text, said);
    }
  },
  async "the setup isn't drawn anew by the timer"() {
    const page = await open({state: setup()});
    await page.click({do: "back"});
    const draws = page.draws;
    await page.timer();
    assert.equal(page.sent("state").length, 1);
    assert.equal(page.draws, draws);
  },
  async "what to sync is shown as it was answered"() {
    const page = await open({state: setup({jobs: {vlans: false, names: false, aliases: true, parents: ["igb1"]}, alerts: {}})});
    await page.click({do: "back"});
    await page.click({do: "back"});
    assert.deepEqual(["vlans", "names", "aliases"].map(k => page.find("f-" + k).checked), [false, false, true]);
  },
  async "a dry run that left a job out doesn't say all matches"() {
    for (const [not_done, title] of [[["names"], /Not everything was checked/], [[], /Everything already matches/]]) {
      const page = await open({state: setup({jobs, alerts: {}}), "setup/dry": run({not_done})});
      await page.press("Try it");
      assert.match(page.text, title);
      assert.doesNotMatch(page.text, /Not checked:/);
    }
    for (const [not_done, said] of [[["names", "wifi"], true], [[], false]]) {
      const page = await open({state: setup({jobs, alerts: {}}), "setup/dry": run({kind: "waiting", applied: false, changes: [change], not_done})});
      await page.press("Try it");
      assert.match(page.text, /The first run would make 1 change/);
      assert.equal(page.text.includes("Not checked: Names, Wi-Fi."), said);
      assert.equal(page.text.includes("Not checked:"), said);
    }
  },
  async "a panel that forgot the answers starts the setup again"() {
    const answers = {state: setup({jobs, alerts: {ntfy: false, token: false, joins: false, hc: false}})};
    const page = await open(answers);
    assert.match(page.text, /Step 5 of 5/);
    answers.state = {...setup(), setup: {}};
    answers["setup/dry"] = {status: 400, error: "The setup isn't complete."};      // the sign-in lasts longer than the answers
    await page.press("Try it");
    assert.match(page.text, /Step 1 of 5.*The setup isn't complete/);
  },
  async "a panel that forgot OPNsense while UniFi was answered starts again"() {
    const answers = {state: setup({unifi: undefined}), "setup/unifi"() { answers.state = setup({opnsense: undefined}); return {}; },
      "setup/opnsense"() { answers.state = setup(); return {}; }};
    const page = await open(answers);
    assert.match(page.text, /Step 2 of 5/);
    await page.click({do: "try-unifi"});
    assert.match(page.text, /Step 1 of 5/);
    assert.ok(!/Trying/.test(page.text), page.text);
    await page.click({do: "try-opn"});
    await page.click({do: "next"});
    await page.click({do: "next"});
    assert.match(page.text, /Step 3 of 5/);
    answers.state = setup({unifi: undefined});
    answers["setup/jobs"] = {status: 400, error: "Connect OPNsense and UniFi first."};
    await page.click({do: "jobs"});
    assert.match(page.text, /Step 2 of 5/);
  },
  async "a setup that starts again asks for the UniFi address and key"() {
    const answers = {state: setup(NO_NAMES), "setup/unifi": {status: 400, error: "Fill this in.", field: "unifi.url"}};
    const page = await open(answers);
    await page.type({pick: "names"}, "", "change", tick);
    assert.match(page.find("b-jobs").tag, / disabled/);
    await page.click({do: "add-admin"});
    assert.match(page.text, /The API key stays\. This local-only admin \(Site Admin\)/);
    answers.state = {...setup(), setup: {}};
    await page.click({do: "try-unifi"});
    assert.match(page.text, /Step 1 of 5/);
    answers.state = setup({unifi: undefined});
    await page.click({do: "try-opn"});
    await page.click({do: "next"});
    assert.ok(page.find("f-unifi_url") && page.find("f-unifi_api_key"), page.text);
  },
  async "Open Overview says when the panel doesn't answer"() {
    const answers = {state: setup({jobs, alerts: {}}), "setup/dry": run({applied: false}),
      "setup/finish"() { answers.state = state(run()); return {}; }, history: entries};
    const page = await open(answers);
    await page.click({do: "dry-first"});
    await page.click({do: "finish"});
    answers.state = "down";
    await page.click({do: "overview"});
    assert.match(page.text, /Setup done.*The panel doesn't answer/);
  },
  async "a new ntfy address asks for the token again"() {
    const page = await open({state: setup({jobs, alerts: {ntfy: true, token: true, joins: false, hc: true}})});
    await page.click({do: "back"});
    assert.ok(!page.find("f-alerts_ntfy_token"));
    assert.match(page.find("open-f-alerts_ntfy_url").tag, /aria-label="Change ntfy address"/);
    await page.click({open: "alerts.ntfy_url"});
    assert.ok(page.find("f-alerts_ntfy_token"));
    assert.match(page.text, /A new address needs it again/);
    await page.type({v: "alerts.ntfy_url"}, "u");
    await page.type({v: "alerts.ntfy_token"}, "t");
    await page.click({do: "alerts"});               // the ping address wasn't touched: not sent, so it stays
    assert.deepEqual(page.sent("setup/alerts"), [{joins: false, ntfy: "u", token: "t"}]);
  },
  async "the setup's end says when no run can start"() {
    const problem = "SYNC_INTERVAL must be a number";
    const answers = {state: {...setup({jobs, alerts: {}}), minutes: null}, "setup/dry": run({applied: false}),
      "setup/finish"() { answers.state = state(null, {problem, minutes: null}); return {}; }, history: entries};
    const page = await open(answers);
    await page.press("Try it");
    assert.match(page.text, /no runs until it is/);
    await page.click({do: "finish"});
    assert.match(page.text, /Setup done, no runs yet SYNC_INTERVAL must be a number/);
    await page.click({do: "overview"});
    assert.match(page.text, /No runs SYNC_INTERVAL/);
  },
  async "what the setup's end asks for"() {
    for (const [limit, label, body] of [[true, "Allow once and turn on", {apply: true, force: true}],
      [false, "Turn on changes", {apply: true, force: false}], [true, "Keep changes off", {apply: false, force: false}]]) {
      const page = await open({state: setup({jobs, alerts: {}}), "setup/dry": run({kind: limit ? "failed" : "waiting", limit, changes: [change]})});
      await page.press("Try it");
      assert.equal(page.text.includes("A run starts now, then every 10 minutes"), !limit);
      await page.press(label);
      assert.deepEqual(page.sent("setup/finish"), [body]);
      assert.match(page.text, body.apply ? /Setup done, first run started Overview shows/ : /Setup done, changes are off .*Turn changes on in Advanced/);
      const five = await open({state: {...setup({jobs, alerts: {}}), minutes: 5}, "setup/dry": run({kind: limit ? "failed" : "waiting", limit})});
      await five.press("Try it");
      assert.match(five.text, /every 5 minutes/);
    }
    const short = await open({state: {...setup({jobs, alerts: {}}), minutes: 2 / 60}, "setup/dry": run()});
    await short.press("Try it");
    assert.match(short.text, /every 0\.1 minutes/);
    let shown;
    short.answers["setup/finish"] = () => { shown = short.text; return {}; };
    await short.press("Keep changes off");
    assert.match(shown, /Saving\u2026/);
  },
  async "what a limit says ends before the advice on it"() {
    for (const why of ["12 changes (limit 10)", "12 changes (limit 10)."]) {
      const page = await open({state: setup({jobs, alerts: {}}), "setup/dry": run({kind: "failed", limit: true, why})});
      await page.press("Try it");
      assert.match(page.text, /\(limit 10\)\. If the list looks right/);
    }
  },
  async "UniFi connected without the page knowing: the setup goes on"() {
    const answers = {state: setup({unifi: undefined}), "setup/unifi"() { answers.state = setup(); return "down"; }};
    const page = await open(answers);
    await page.click({do: "try-unifi"});
    await page.click({do: "next"});
    assert.match(page.text, /Step 3 of 5/);
  },
  async "new devices stay ticked when Alerts went on without an address"() {
    const page = await open({state: setup({jobs, alerts: {ntfy: false, token: false, joins: false, hc: false}})});
    await page.click({do: "back"});
    assert.ok(page.find("f-joins").checked);
  },
  async "what is ticked stays when UniFi or its site changes"() {
    const answers = {state: setup(NO_NAMES), "setup/unifi"() { answers.state = setup({unifi: {...unifi, admin: true}}); return {}; },
      "setup/site"({site}) { answers.state.setup.unifi.site = site; return {}; }};
    const page = await open(answers), ticked = () => ["vlans", "names", "aliases", "card:igb1"].map(k => page.find("f-" + k.replace(":", "_")).checked);
    await page.type({pick: "card:igb1"}, "", "change", untick);
    await page.type({pick: "aliases"}, "", "change", tick);
    const want = ticked();
    assert.deepEqual(want, [true, false, true, false]);
    await page.click({do: "add-admin"});
    await page.type({v: "unifi.username"}, "u");
    await page.type({v: "unifi.password"}, "p");
    await page.click({do: "try-unifi"});
    assert.deepEqual(page.sent("setup/unifi"), [{keep: true, user: "u", password: "p"}]);
    await page.click({do: "next"});
    assert.deepEqual(ticked(), want);
    await page.click({do: "back"});
    page.find("site").value = "halle";
    await page.click({do: "next"});
    assert.deepEqual(ticked(), want);
    await page.click({do: "jobs"});
    assert.deepEqual(page.sent("setup/jobs"), [{vlans: true, names: false, aliases: true, parents: []}]);
    assert.ok(page.find("f-joins").checked);        // the admin can read names now
    for (const box of [untick, tick]) {
      await page.type({pick: "joins"}, "", "change", box);
      for (const site of ["default", "halle"]) {
        await page.click({do: "back"});
        await page.click({do: "back"});
        page.find("site").value = site;
        await page.click({do: "next"});
        await page.click({do: "jobs"});
        assert.equal(page.find("f-joins").checked, box.checked);
      }
    }
    await page.type({pick: "joins"}, "", "change", untick);
    for (let i = 0; i < 3; i++) await page.click({do: "back"});
    await page.click({do: "redo-opn"});
    await page.click({do: "try-opn"});              // another OPNsense: what to sync is asked again, this isn't
    for (const button of ["next", "next"]) await page.click({do: button});
    assert.deepEqual(ticked(), [true, true, false, true]);
    await page.click({do: "jobs"});
    assert.ok(!page.find("f-joins").checked);
    await page.type({pick: "joins"}, "", "change", tick);
    await page.click({do: "back"});
    await page.click({do: "back"});
    answers["setup/site"] = ({site}) => { Object.assign(answers.state.setup.unifi, {site, reads_names: false}); return {}; };
    page.find("site").value = "default";
    await page.click({do: "next"});
    for (const pick of ["names", "aliases"]) await page.type({pick}, "", "change", untick);
    await page.click({do: "jobs"});
    assert.ok(!page.find("f-joins").checked);       // ticked by hand, but the names there can't be read
  },
  async "a site that is refused stays the one shown"() {
    const page = await open({state: setup(), "setup/site": {status: 400, error: "No Site Admin", field: "unifi.password"}});
    await page.click({do: "back"});
    page.find("site").value = "halle";
    await page.click({do: "next"});
    assert.match(page.text, /Step 2 of 5.*No Site Admin/);
    assert.equal(page.find("site").value, "halle");
    await page.click({do: "redo-unifi"});           // the refusal is over: the server's again
    await page.click({do: "back"});
    assert.equal(page.find("site").value, "default");
    let shown;
    page.answers["setup/site"] = () => { shown = page.find("site").value; return {}; };
    page.find("site").value = "halle";
    await page.click({do: "next"});
    assert.equal(shown, "halle");                   // also while it is tried
  },
  async "a UniFi with a local admin alone is changed as one"() {
    const page = await open({state: setup({unifi: {...unifi, key: false, admin: true}})});
    await page.click({do: "back"});
    await page.click({do: "redo-unifi"});
    await page.type({v: "unifi.username"}, "u");
    await page.type({v: "unifi.password"}, "p");
    await page.click({do: "try-unifi"});
    assert.deepEqual(page.sent("setup/unifi"), [{url: "https://u", user: "u", password: "p"}]);
    await page.click({do: "redo-unifi"});
    assert.equal(page.find("f-unifi_password").value, "");          // what was sent is forgotten
    assert.match(page.text, /port 11443; a console needs none; a self-hosted Network Application 8443\./);
    await page.click({do: "mode"});
    assert.ok(page.find("f-unifi_api_key") && !page.find("f-unifi_username"));
    assert.match(page.text, /port 11443; a console needs none\./);
    await page.type({v: "unifi.api_key"}, "k");
    await page.click({do: "try-unifi"});
    await page.click({do: "redo-unifi"});
    await page.click({do: "mode"});
    assert.equal(page.find("f-unifi_api_key").value, "");
    await page.click({do: "back"});
    await page.click({do: "back"});
    await page.click({do: "redo-opn"});
    assert.deepEqual(page.sent("setup/unifi")[1], {url: "https://u", key: "k"});
    for (const k of ["key", "secret"]) await page.type({v: "opnsense." + k}, k);
    await page.click({do: "try-opn"});
    assert.deepEqual(page.sent("setup/opnsense"), [{url: "https://o", key: "key", secret: "secret"}]);
    await page.click({do: "redo-opn"});
    assert.deepEqual(["key", "secret"].map(k => page.find("f-opnsense_" + k).value), ["", ""]);
  },
  async "cards are typed where OPNsense lists none"() {
    const page = await open({state: setup({opnsense: {url: "https://o", certificate: "", cards: []}})});
    await page.type({v: "cards"}, " igb1, igb2 ,");
    await page.click({do: "jobs"});
    assert.deepEqual(page.sent("setup/jobs")[0].parents, ["igb1", "igb2"]);
    const none = {url: "https://o", certificate: "", cards: []};
    const answered = await open({state: setup({opnsense: none, jobs})});
    await answered.click({do: "back"});
    assert.equal(answered.find("f-cards").value, "igb1");
    const moved = await open({state: setup({opnsense: none}), "setup/unifi": {}, "setup/site": {}});
    await moved.type({v: "cards"}, "igb3");
    await moved.click({do: "back"});
    await moved.click({do: "redo-unifi"});
    await moved.click({do: "try-unifi"});
    moved.find("site").value = "halle";
    await moved.click({do: "next"});
    assert.equal(moved.find("f-cards").value, "igb3");
  },
  async "a dry run that fails says why, and one is made after Alerts"() {
    const answers = {state: setup({jobs}), "setup/alerts"() { answers.state = setup({jobs, alerts: {}}); return {}; },
      "setup/dry": run({kind: "failed", why: "", fails: ["Halle"]})};
    const page = await open(answers);
    await page.type({v: "alerts.healthchecks_url"}, "h");
    await page.click({do: "alerts"});
    assert.deepEqual(page.sent("setup/alerts"), [{joins: true, ntfy: "", token: "", hc: "h"}]);
    await page.timer();                             // follow()'s own
    await page.timer();
    assert.equal(page.sent("setup/dry").length, 1);
    assert.match(page.text, /The dry run failed.*Halle/);
    await page.press("Try again");
    assert.equal(page.sent("setup/dry").length, 2);
  },

  async "the password is typed twice, with the log's code"() {
    const page = await open({state: {screen: "signin"}, password() { page.answers.state = state(run()); return {session: "abc"}; }, history: entries,
      signout() { page.answers.state = {screen: "signin"}; return {}; }});
    await page.click({do: "forgot"});
    assert.equal(page.sent("code").length, 1);
    await page.click({do: "signinpage"});
    assert.match(page.text, /Sign in/);
    await page.click({do: "forgot"});
    await page.click({do: "code"});
    assert.match(page.text, /Done, look at the log/);
    assert.match(page.find("f-code").tag, / placeholder="XXXX-XXXX-XXXX"/);
    await page.type({v: "code"}, "ABCD-EFGH-JKMN");
    await page.type({v: "password"}, "one");
    await page.type({v: "again"}, "two");
    await page.press("Save password");
    assert.match(page.text, /The two passwords differ/);
    assert.equal(page.sent("password").length, 0);
    await page.type({v: "again"}, "one");
    await page.press("Save password");
    assert.deepEqual(page.sent("password"), [{code: "ABCD-EFGH-JKMN", password: "one"}]);
    assert.match(page.text, /Everything is in sync/);
    assert.deepEqual([page.kept, page.sessions.at(-1)], [{panel: "abc"}, "abc"]);       // it signs in too
    await page.click({do: "signout"});
    assert.doesNotMatch(page.text, /Choose a new password/);
  },
  async "a refused \"Forgot it\" goes back to the sign-in, unless there was a code in the last minute"() {
    for (const [status, says, not] of [[403, /Sign in/, /The code is in/], [429, /The code is in/, /Forgot it/]]) {
      const page = await open({state: {screen: "signin"}, code: {status, error: "Refused.", field: status === 429 ? "code" : ""}});
      await page.click({do: "forgot"});
      assert.match(page.text, says);
      assert.match(page.text, /Refused\./);
      assert.doesNotMatch(page.text, not);
    }
  },
  async "a tab that couldn't load yet stays as it is when another signs out"() {
    const page = await open({state: "down"}), drawn = page.draws;
    page.storage({key: "panel", newValue: null});
    assert.equal(page.draws, drawn);
  },
  async "keys and passwords are never readable, and a password is forgotten once sent"() {
    const hidden = (page, ...ids) => { for (const id of ids) assert.match(page.find("f-" + id).tag, /type="password"/, id); };
    const answers = {state: {screen: "password", new: true}, history: entries, settings: {groups: fields},
      password() { answers.state = state(run()); return {session: "abc"}; }, signin() { answers.state = state(run()); return {session: "abc"}; },
      signout() { answers.state = {screen: "signin"}; return {}; }};
    const page = await open(answers);
    hidden(page, "password", "again");
    for (const v of ["password", "again"]) await page.type({v}, "x");
    await page.click({do: "password"});
    for (const button of ["password", "signin"]) {
      if (button === "signin") { await page.type({v: "password"}, "x"); await page.click({do: button}); }
      await page.click({do: "signout"});
      assert.equal(page.find("f-password").value, "");
    }
    hidden(page, "password");
    await page.click({do: "signin"});
    await page.click({tab: "adv"});
    await page.click({open: "unifi.api_key"});
    hidden(page, "unifi_api_key");
    hidden(await open({state: setup({opnsense: undefined, unifi: undefined})}), "opnsense_key", "opnsense_secret");
    const uni = await open({state: setup({unifi: undefined})});
    hidden(uni, "unifi_api_key");
    await uni.click({do: "mode"});
    hidden(uni, "unifi_password");
    hidden(await open({state: setup({jobs})}), "alerts_ntfy_url", "alerts_ntfy_token", "alerts_healthchecks_url");
    assert.deepEqual(page.sent("signin")[0], {password: "x"});
  },
  async "a button at the end of each password field shows its text, until the next button"() {
    const seen = (page, id) => [page.find("f-" + id).tag.match(/type="(\w+)"/)[1], page.find("f-" + id).value,
      page.html.match(new RegExp(`id="show-f-${id}"[^>]* aria-label="([^"]*)"[^>]*>(\\w+)</button></div>`)).slice(1).join("|")];
    const answers = {state: {screen: "password", new: true}, history: entries, settings: {groups: fields},
      password: {status: 400, error: "Too short.", field: "password"}};
    const page = await open(answers);
    assert.deepEqual(seen(page, "password"), ["password", "", "Show Password|Show"]);
    await page.type({v: "password"}, "Halle");
    page.find("show-f-password").focus();
    await page.click({show: "password"});
    assert.deepEqual(seen(page, "password"), ["text", "Halle", "Hide Password|Hide"]);
    assert.equal(page.focused, "show-f-password");
    assert.equal(seen(page, "again")[0], "password");                  // each its own
    assert.match(page.find("show-f-password").tag, /type="button"/);   // else Enter in the form would press it
    assert.deepEqual([page.down({show: "password"}), page.down({do: "password"})], [false, true]);
    assert.match(page.find("f-password").tag, /autocorrect="off" spellcheck="false"/);
    await page.type({v: "password"}, "Halle2");
    page.find("f-password").focus();
    page.find("f-password").setSelectionRange(2, 2);
    await page.click({show: "password"});
    assert.deepEqual([page.focused, page.find("f-password").selectionStart], ["f-password", 2]);
    assert.deepEqual(seen(page, "password"), ["password", "Halle2", "Show Password|Show"]);
    await page.type({v: "again"}, "Halle2");
    for (const v of ["password", "again"]) await page.click({show: v});
    await page.click({do: "password"});                                 // refused: what was typed stays, hidden again
    assert.match(page.text, /Too short/);
    for (const v of ["password", "again"]) assert.deepEqual(seen(page, v).slice(0, 2), ["password", "Halle2"]);
    assert.equal(page.sent("password").length, 1);

    answers.state = state(run());
    const adv = await open(answers);
    await adv.click({tab: "adv"});
    await adv.click({open: "unifi.api_key"});
    assert.deepEqual(seen(adv, "unifi_api_key"), ["password", "", "Show Key|Show"]);
    await adv.type({key: "unifi.api_key"}, "schl", "input", {type: "password"});
    await adv.click({show: "unifi.api_key"});
    assert.deepEqual(seen(adv, "unifi_api_key"), ["text", "schl", "Hide Key|Hide"]);
    assert.match(adv.find("f-unifi_api_key").tag, /autocorrect="off" spellcheck="false"/);
    await adv.click({tab: "over"});
    await adv.click({tab: "adv"});
    assert.deepEqual(seen(adv, "unifi_api_key").slice(0, 2), ["password", "schl"]);
    const uni = await open({state: setup({unifi: undefined})});
    await uni.click({show: "unifi.api_key"});
    assert.equal(seen(uni, "unifi_api_key")[0], "text");
    uni.storage({key: "panel", newValue: null});                        // another tab signed out
    await uni.settle();
    assert.equal(seen(uni, "unifi_api_key")[0], "password");
  },
  async "a page over plain http says so"() {
    for (const [protocol, said] of [["http:", true], ["https:", false]])
      assert.equal((await open({state: {screen: "signin"}}, protocol)).text.includes("isn't encrypted (http)"), said);
    const says = page => assert.match(page.text, /isn't encrypted \(http\)/);
    says(await open({state: {screen: "password", new: true}}, "http:"));
    for (const more of [{opnsense: undefined}, {unifi: undefined}, {jobs}]) says(await open({state: setup(more)}, "http:"));
    const page = await open({state: state(run()), history: entries, settings: {groups: fields}}, "http:");
    await page.click({tab: "adv"});
    says(page);
  },
  async "an answer that isn't the panel's is none"() {
    const page = await open({state: "no JSON"});         // a proxy's own page
    assert.match(page.text, /No connection The panel doesn't answer/);
    assert.match((await open({state: {status: 502, raw: true}})).text, /No connection HTTP 502/);
  },
  async "signed out meanwhile: the sign-in, without an error"() {
    const page = await panelWith(run());
    page.answers.pause = () => { page.answers.state = {screen: "signin"}; return {status: 401, error: "Sign in first."}; };
    await page.press("Pause");
    await page.press("Yes, pause");
    assert.match(page.text, /Sign in/);
    assert.doesNotMatch(page.text, /Sign in first/);
    const other = await panelWith(run());
    other.answers.settings = {status: 401, error: "Sign in first."};
    other.answers.state = {screen: "signin"};
    await other.click({tab: "adv"});
    assert.match(other.text, /Sign in/);
    assert.doesNotMatch(other.text, /Sign in first/);
  },
  async "settings that can't be read say why"() {
    const page = await panelWith(run());
    page.answers.settings = {status: 400, error: "sync.env can't be read"};
    await page.click({tab: "adv"});
    assert.match(page.text, /sync\.env can't be read/);
    assert.doesNotMatch(page.text, /Loading/);
  },
  async "a panel over an existing config.toml says the settings stay"() {
    for (const [fresh, said] of [[true, /Set up the sync First, a password/], [false, /Choose the panel's password Your settings and keys stay as they are/]])
      assert.match((await open({state: {screen: "password", new: fresh}})).text, said);
  },

  async "the page is drawn again only when something changed"() {
    const page = await panelWith(run());
    let draws = page.draws;
    page.answers.state.now += 6;
    await page.timer();
    assert.equal(page.draws, draws);
    page.answers.state.running = "run";
    await page.timer();
    assert.equal(page.draws, draws + 1);
    assert.match(page.text, /Running/);
    await page.click({tab: "runs"});                // nothing there moves with the time
    draws = page.draws;
    page.answers.state = "down";
    await page.timer();
    await page.timer();
    assert.equal(page.draws, draws + 1);
    assert.match(page.text, /The panel doesn't answer/);
    page.answers.state = state(run());
    await page.timer();
    assert.doesNotMatch(page.text, /doesn't answer/);
  },
  async "Advanced isn't drawn again under what is typed"() {
    const page = await panelWith(run());
    page.answers.settings = {groups: fields};
    await page.click({tab: "adv"});
    const draws = page.draws;
    page.answers.state.running = "run";
    await page.timer();
    assert.equal(page.draws, draws);
    for (const [answer, said] of [["down", true], [state(run()), false]]) {      // but it says when the panel is gone, and back
      page.answers.state = answer;
      await page.timer();
      await page.timer();
      assert.equal(page.text.includes("The panel doesn't answer"), said);
    }
    assert.equal(page.draws, draws + 2);
  },
  async "nothing is asked for while the page is hidden or the setup has just ended"() {
    const page = await panelWith(run());
    page.document.hidden = true;
    await page.timer();
    assert.equal(page.sent("state").length, 1);
    page.document.hidden = false;
    await page.timer();
    assert.equal(page.sent("state").length, 2);
    const answers = {state: setup({jobs, alerts: {}}), "setup/dry": run({applied: false}),
      "setup/finish"() { answers.state = state(run()); return {}; }, history: entries};
    const ended = await open(answers);
    await ended.press("Try it");
    await ended.click({do: "finish"});
    const asked = ended.sent("state").length;
    await ended.timer();
    assert.equal(ended.sent("state").length, asked);
  },
  async "yesterday is the calendar's, also when the clocks change"() {
    const zone = process.env.TZ;
    process.env.TZ = "Europe/Paris";
    try {
      for (const [now, then] of [["2027-03-29T00:30:00+02:00", "2027-03-28T12:00:00+02:00"], ["2027-10-31T23:30:00+01:00", "2027-10-30T12:00:00+02:00"]]) {
        const page = await panelWith(run({t: Date.parse(then) / 1000}), {now: Date.parse(now) / 1000});
        assert.match(page.text, /Last run Yesterday/);
      }
    } finally { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; }
  },
  async "a second click while one is being done does nothing"() {
    const page = await panelWith(run());
    await page.press("Pause");
    await Promise.all([page.click({do: "pause-yes"}), page.click({do: "signout"})]);
    assert.equal(page.sent("pause").length, 1);
    assert.equal(page.sent("signout").length, 0);
  },
  async "a minute passes: Overview is drawn again, Runs isn't"() {
    const noon = Math.floor(new Date().setHours(12, 0, 10, 0) / 1000);        // no new day in it
    for (const [tab, more] of [["over", 1], ["runs", 0]]) {
      const page = await panelWith(run(), {now: noon});
      await page.click({tab});
      const draws = page.draws;
      page.answers.state.now += 60;
      await page.timer();
      assert.equal(page.draws, draws + more, tab);
    }
  },
  async "a page opened while the panel was down goes on by itself"() {
    const page = await open({state: "down"});
    assert.match(page.text, /No connection/);
    Object.assign(page.answers, {state: state(run()), history: entries});
    await page.timer();
    assert.match(page.text, /Everything is in sync/);
    assert.doesNotMatch(page.text, /doesn't answer/);
  },
  async "the history is read again after a restart of the panel"() {
    const page = await panelWith(run());
    assert.equal(page.sent("state").length, 1);
    await page.timer();
    assert.equal(page.sent("history").length, 1);
    page.answers.state.last = run({t: NOW - 5});    // the count starts again, and is the same by chance
    await page.timer();
    assert.equal(page.sent("history").length, 2);
  },
  async "the title tells what the last run left"() {
    for (const [last, more, title] of [
      [null, {}, "No run yet"], [run(), {}, "Everything is in sync"], [run(), {running: "run"}, "Running"],
      [run({kind: "waiting", applied: false, changes: [change]}), {}, "1 change waiting"],
      [run({kind: "waiting", changes: [{...change, left: 1}]}), {}, "1 change not made"],
      [run({kind: "changed", made: 1, changes: [change]}), {}, "Everything is in sync"],
      [run({kind: "changed", made: 1, changes: [change, {...change, left: 1}]}), {}, "1 change not made"],
      [run({kind: "changed", made: 500, changes: [change], more: 3, beyond: ["vlans"]}), {}, "Some changes not made"],
      [run({kind: "failed", why: "down"}), {}, "The last run failed"],
      [run({kind: "failed", limit: true}), {}, "The last run stopped at a limit"],
      [run(), {problem: "SYNC_INTERVAL"}, "No runs"], [run(), {problem: "Line 3", jobs: {}}, "config.toml can't be read"]]) {
      const page = await panelWith(last, more);
      assert.equal(plain(page.html.match(/<h1[^>]*>(.*?)<\/h1>/)[1]).trim().replace("\u2026", ""), title);
    }
  },
  async "when the next run comes"() {
    for (const [more, text] of [[{}, /Next at /], [{next: NOW}, /The next one starts now/], [{paused: true}, /no runs on their own/]])
      assert.match((await panelWith(run(), more)).text, text);
    assert.doesNotMatch((await panelWith(run(), {running: "run", next: NOW})).text, /starts now|Next at/);
  },
  async "Overview's run buttons"() {
    const waits = run({kind: "waiting", applied: false, changes: [change]});
    for (const [last, label, what] of [[run(), "Run now", "run"], [run(), "Dry run", "dry"], [waits, "Make these changes", "apply"], [waits, "Run now", "run"]]) {
      const page = await panelWith(last);
      await page.press(label);
      assert.deepEqual(page.sent("run"), [{what}]);
    }
    assert.doesNotMatch((await panelWith(run({kind: "waiting", changes: [{...change, left: 1}]}))).text, /Make these changes/);
    for (const more of [{running: "run"}, {problem: "x"}]) {
      const {find} = await panelWith(run({kind: "failed", limit: true}), more);
      for (const id of ["b-force", "b-run", "b-dry"]) assert.match(find(id).tag, / disabled/, id);
    }
    assert.match((await panelWith(run(), {apply: false})).text, /Turn them on/);
    assert.doesNotMatch((await panelWith(run(), {apply: false})).html, /id="b-dry"/);
    for (const more of [{apply: false, problem: "x"}, {apply: null}, {}])            // null: not known
      assert.doesNotMatch((await panelWith(run(), more)).text, /Turn them on/);
  },
  async "a run past a limit is named for what it does"() {
    const last = run({kind: "failed", limit: true, applied: false});
    for (const [apply, label, not] of [[true, "Allow this once", "Make these changes anyway"], [false, "Make these changes anyway", "Allow this once"]]) {
      const page = await panelWith({...last, why: "Too many", changes: [change]}, {apply});
      assert.ok(page.text.includes(label) && !page.text.includes(not), page.text);
      assert.match(page.html.split('class="card bar"')[0], /id="b-run"[\s\S]*id="b-dry"[\s\S]*Too many[\s\S]*Halle/);
      assert.doesNotMatch((await panelWith({...last, why: "Too many"}, {running: "run"})).text, /Too many/);
      await page.press(label);
      assert.deepEqual(page.sent("run"), [{what: "force"}]);
    }
  },
  async "each job's row"() {
    const said = "Wi-Fi 'Haus' is on 'Presse', not on 'Halle'";
    const page = await panelWith(run({not_done: ["names"], notes: [said, "Other"]}));
    assert.match(page.text, /Wi-Fi to check/);
    assert.match((await panelWith(run({not_done: ["names"]}))).text, /Not everything was checked/);
    const part = await panelWith(run({kind: "waiting", applied: false, changes: [change], not_done: ["names"]}));
    assert.match(part.card("Names"), /Halle.* 1 waiting/);          // what is held back doesn't hide it
    assert.match(page.card("Wi-Fi"), /Wi-Fi 'Haus' is on .* 1 to check/);
    assert.match(page.card("Names"), /Not checked/);
    assert.match(page.card("Networks"), /In sync/);
    assert.match(page.card("Aliases"), /Switch it on in Advanced.* Off/);
    assert.match((await panelWith(run({kind: "failed", planned: false}))).card("Networks"), /Not checked/);
    const only = await panelWith(run(), {jobs: {...state(run()).jobs, aliases: true}, only: ["vlans", "names", "wifi"]});
    assert.match(only.card("Aliases"), /SYNC_ARGS has --only without it Not checked/);
    assert.match((await panelWith(run(), {jobs: {...state(run()).jobs, aliases: true}})).card("Aliases"), /^ Aliases UniFi tags to OPNsense Not checked $/);
    assert.match((await panelWith(run({kind: "changed", made: 1, changes: [{...change, left: 1}]}))).card("Names"), /Halle.* 1 not made/);
    const cut = await panelWith(run({kind: "waiting", applied: false, changes: [change], more: 3, beyond: ["vlans"]}));      // past those it gets
    assert.match(cut.card("Networks"), /Waiting/);
    for (const more of [{kind: "changed", made: 500}, {kind: "failed", applied: false}])
      assert.match((await panelWith(run({more: 3, beyond: ["vlans"], ...more}))).card("Networks"), /Not made/);
    assert.match(page.text, /Notes \(2\)/);
    assert.match((await panelWith(run(), {problem: "Line 3", jobs: {}})).card("Networks"), /Not checked/);
    assert.match((await panelWith(run({kind: "changed", made: 1, changes: [change]}))).card("Names"), /In sync/);
    const seven = [1, 2, 3, 4, 5, 6, 7].map(i => ({...change, text: "Halle " + i}));
    assert.match((await panelWith(run({kind: "waiting", applied: false, changes: seven}))).card("Names"), /Halle 5 and 2 more 7 waiting/);
    const called = "Wi-Fi 'Gast' Box (02:00:00:00:01:77): no Hosts entry; no address known";      // a device's name, not a Wi-Fi's
    assert.match((await panelWith(run({notes: [called]}))).card("Wi-Fi"), /In sync/);
  },
  async "a failed run's changes count as made"() {
    const failed = {t: NOW - 60, took: 2, kind: "failed", why: "down", changes: [change, {...change, text: "Presse", left: 1}], more: 0, made: 1, log: "x"};
    const page = await panelWith(run({kind: "changed", made: 1}), {}, [{t: NOW - 30, kind: "quiet"}, failed]);
    const latest = page.html.split("Latest changes")[1].split("All runs")[0];
    assert.ok(latest.includes("Halle") && !latest.includes("Presse"), latest);
    assert.match(page.text, /Last change /);
    assert.doesNotMatch((await panelWith(run({kind: "failed", why: "down"}), {}, [failed])).text, /Last change /);
    const many = [1, 2, 3, 4, 5].map(i => ({...failed, t: NOW - 60 * i, kind: "changed", changes: [{...change, text: "Halle " + i}]}));
    const rows = (await panelWith(run(), {}, many)).html.split("Latest changes")[1].split("All runs")[0];
    assert.deepEqual(rows.match(/Halle \d/g), ["Halle 1", "Halle 2", "Halle 3", "Halle 4"]);
    await page.click({tab: "runs"});
    await page.click({filter: "chg"});
    assert.match(page.text, /This run failed/);
    assert.doesNotMatch(page.text, /No changes at/);
    await page.type({}, "vlans", "change", {id: "job", value: "vlans"});
    assert.match(page.text, /No runs like that/);
    await page.type({}, "names", "change", {id: "job", value: "names"});
    assert.match(page.text, /This run failed/);
    await page.click({filter: "all"});
    await page.type({}, "", "change", {id: "job", value: ""});
    assert.match(page.text, /No changes at/);
  },
  async "Runs says what there is"() {
    const page = await panelWith(null);
    await page.click({tab: "runs"});
    assert.match(page.text, /No runs yet/);
    const quiet = await panelWith(run(), {}, [{t: NOW - 7200, to: NOW - 60, n: 12, kind: "quiet"}]);
    await quiet.click({tab: "runs"});
    assert.match(quiet.text, /12 runs without changes, .+ to /);
    const many = await panelWith(run(), {}, [{t: NOW - 60, took: 1, kind: "changed", why: "", changes: [change], more: 100, made: 90, log: ""}]);
    await many.click({tab: "runs"});
    assert.match(many.text, /90 changes made/);
    const full = await panelWith(run(), {}, [{t: NOW - 7200, to: NOW - 60, n: 3, kind: "failed", why: "down", more: 0, made: 0, log: "trace",
      changes: [{...change, lines: ["Gast"], left: 1}, {...change, text: "Aula"}]}]);
    await full.click({tab: "runs"});
    assert.match(full.html, /<h3>[^<]+<\/h3>/);
    assert.match(full.text, /3 runs failed 3 runs, .+ to .+ down Halle Not made Gast Aula Names Log of the last run trace/);
    const long = await panelWith(run(), {}, [{t: NOW - 60, took: 1, kind: "changed", why: "", more: 100, made: 114, log: "",
      changes: Array.from({length: 14}, (_, i) => ({...change, text: `Halle ${i + 1}.`}))}]);
    await long.click({tab: "runs"});
    assert.match(long.text, / Halle 12\. Names 102 more Halle 13\. Names Halle 14\. Names and 100 more /);
    const one = {took: 1, why: "", changes: [change], more: 0, made: 0, log: ""};
    const each = await panelWith(run(), {}, [{...one, t: NOW - 60, kind: "changed", made: 1}, {...one, t: NOW - 120, kind: "waiting"},
      {...one, t: NOW - 180, kind: "failed", changes: []}]);
    await each.click({tab: "runs"});
    for (const [filter, shown] of [["all", [60, 120, 180]], ["chg", [60, 120]], ["bad", [180]]]) {
      await each.click({filter});
      assert.deepEqual([...each.html.matchAll(/id="r(\d+)"/g)].map(m => NOW - m[1]), shown, filter);
    }
  },
  async "a run on the bar opens in Runs"() {
    const failed = {t: NOW - 60, took: 1, kind: "failed", why: "down", changes: [], more: 0, made: 0, log: ""};
    const page = await panelWith(run({kind: "failed", why: "down"}), {recent: [[NOW - 60, "failed"]]}, [failed]);
    await page.click({tab: "runs"});
    await page.click({filter: "chg"});
    await page.type({}, "names", "change", {id: "job", value: "names"});
    await page.click({tab: "over"});
    await page.click({ev: failed.t});
    assert.match(page.html, new RegExp(`class="card sel" id="r${failed.t}"`));
    // One that repeats for days is one entry, from the first of them: one mark on the bar.
    const long = await panelWith(run({kind: "failed", why: "down"}), {recent: [[NOW - 120, "failed"], [NOW - 60, "failed"]]},
      [{...failed, t: NOW - 90000, to: NOW - 60, n: 3}]);
    assert.equal(long.html.match(/data-ev=/g).length, 1);
    await long.click({ev: NOW - 90000});
    await long.click({filter: "chg"});
    await long.type({}, "names", "change", {id: "job", value: "names"});
    await long.click({tab: "over"});
    await long.click({tab: "runs"});                // the tab keeps what is picked
    assert.match(long.text, /No runs like that/);
    await long.click({tab: "over"});
    await long.byId("b-allruns");
    assert.match(long.text, /3 runs failed/);
    // Quiet ones and those of the day before have no mark.
    const marks = await panelWith(run(), {recent: [[NOW - 180000, "failed"], [NOW - 120, "quiet"], [NOW - 60, "failed"]]},
      [failed, {t: NOW - 120, kind: "quiet"}, {...failed, t: NOW - 180000}]);
    assert.deepEqual([marks.html.match(/data-ev=/g).length, marks.html.match(/<rect/g).length], [1, 2]);
  },
  async "Pause and Resume send what they say"() {
    for (const [paused, labels] of [[false, ["Pause", "Yes, pause"]], [true, ["Resume"]]]) {
      const page = await panelWith(run(), {paused});
      for (const label of labels) await page.press(label);
      assert.deepEqual(page.sent("pause"), [{on: !paused}]);
    }
  },
  async "Pause asks first, and only Yes pauses"() {
    const asks = /Pause the runs\? If you use healthchecks\.io, it will send an alert\./;
    const page = await panelWith(run());
    assert.doesNotMatch(page.text, asks);
    for (let i = 0; i < 2; i++) {                    // pressed twice: still only asked
      await page.press("Pause");
      assert.match(page.text, asks);
      assert.equal(page.focused, "b-pause-no");      // the one that changes nothing
    }
    page.answers.state.last = run({t: NOW - 5});
    await page.timer();                              // a run ended meanwhile
    assert.match(page.text, asks);
    assert.equal(page.focused, "b-pause-no");
    await page.press("Cancel");
    assert.doesNotMatch(page.text, asks);
    assert.equal(page.focused, "b-pause");
    await page.press("Pause");
    await page.click({tab: "runs"});                 // whatever else is clicked takes the question back
    await page.click({tab: "over"});
    assert.doesNotMatch(page.text, asks);
    assert.deepEqual(page.sent("pause"), []);
    page.answers.pause = () => { page.answers.state.paused = true; return {}; };
    await page.press("Pause");
    await page.press("Yes, pause");
    assert.deepEqual(page.sent("pause"), [{on: true}]);
    assert.doesNotMatch(page.text, asks);
    assert.match(page.html, />Resume<\/button>/);
    assert.equal(page.focused, "b-pause");
  },
  async "a click beside the question takes it back, one in it doesn't"() {
    const page = await panelWith(run());
    await page.press("Pause");
    await page.beside(".ask");
    assert.match(page.text, /Pause the runs\?/);
    const draws = page.draws;
    await page.beside();
    assert.doesNotMatch(page.text, /Pause the runs\?|Yes, pause/);
    assert.match(page.text, /Run now Dry run Pause Last 24 hours/);         // the rest is still there
    assert.equal(page.draws, draws);                 // not drawn anew: the click may be opening a part of the page
    page.answers.state.last = run({t: NOW - 5});
    await page.timer();
    assert.ok(page.draws > draws);
    assert.doesNotMatch(page.text, /Pause the runs\?/);
    assert.deepEqual(page.sent("pause"), []);
  },
  async "on a phone too a tap beside the question takes it back"() {
    const page = await panelWith(run());
    assert.equal(page.takesTaps, false);             // else each tap on the empty page flashes
    await page.press("Pause");
    await page.tap();
    assert.doesNotMatch(page.text, /Pause the runs\?/);
    assert.equal(page.takesTaps, false);
    const css = fs.readFileSync(process.argv[2], "utf8"), rule = css.match(/#frame:has\(\.ask\)\{([^}]*)\}/)[1].split(";");
    for (const part of ["max-width:none", "margin:0", "min-height:100dvh"]) assert.ok(rule.includes(part), part);       // it takes them on the whole window
    const [, width, below, above, side] = css.match(/#frame\{[^}]*max-width:(\d+)px;margin:0 auto (\d+)px;padding:(\d+)px (\d+)px 0\}/);
    assert.ok(rule.includes(`padding:${above}px max(${side}px,50% - ${width / 2 - side}px) ${below}px`), "the page moves when the question opens");
  },
  async "pausing leaves the focus where it was moved meanwhile"() {
    const page = await panelWith(run());
    await page.press("Pause");
    page.answers.pause = () => { page.find("b-allruns").focus(); return {}; };
    await page.press("Yes, pause");
    assert.equal(page.focused, "b-allruns");
  },
  async "a pause that fails says so, and can be asked for again"() {
    const page = await panelWith(run());
    await page.press("Pause");
    page.answers.pause = "down";
    await page.press("Yes, pause");
    assert.match(page.html, /<div id="rest"><p class="note bad" role="alert">The panel doesn&#39;t answer/);
    assert.doesNotMatch(page.text, /Pause the runs\?/);
    assert.equal(page.focused, "b-pause");
    await page.press("Pause");
    assert.match(page.text, /Pause the runs\?/);
    assert.doesNotMatch(page.text, /doesn't answer/);         // the last try's error is gone
  },
  async "paused in another tab: the question is gone, also once resumed there"() {
    const page = await panelWith(run());
    await page.press("Pause");
    for (const paused of [true, false]) {
      page.answers.state.paused = paused;
      await page.timer();
      assert.doesNotMatch(page.text, /Pause the runs\?/);
      assert.equal(page.focused, "b-pause");         // the button that asked: Cancel, which had the focus, is gone
    }
  },
  async "names from the servers are only text"() {
    const text = HOSTILE;
    const entry = {t: NOW - 60, took: 2, kind: "failed", why: text, changes: [{...change, text, lines: [text]}], more: 0, made: 1, log: text};
    const page = await panelWith(run({kind: "failed", why: text, notes: [text, `Wi-Fi '${text}`]}), {}, [entry]);
    assert.ok(!page.html.includes("<img") && page.html.includes("&lt;img"));
    await page.click({tab: "runs"});
    assert.ok(!page.html.includes("<img") && page.html.includes("&lt;img"));
  },

  async "names from the servers are only text on every page"() {
    const safe = page => assert.ok(!page.html.includes("<img") && page.html.includes("&lt;img"), page.html);
    const cards = [{id: "igb1", text: HOSTILE, on: true, vlans: []}, {id: "igb2", text: "igb2", on: true, vlans: [HOSTILE]},
      {id: HOSTILE, text: "igb3", on: true, vlans: []}];
    for (const which of [0, 1, 2]) safe(await open({state: setup({opnsense: {url: "https://o", certificate: "", cards: [cards[which]]}})}));
    for (const more of [{sites: [["default", HOSTILE], ["halle", "Halle"]]}, {sites: [["default", HOSTILE]]}, {sites: [[HOSTILE, "x"], ["halle", "Halle"]]}, {certificate: HOSTILE}]) {
      const page = await open({state: setup({unifi: {...unifi, ...more}})});
      await page.click({do: "back"});
      safe(page);
    }
    const opn = await open({state: setup({unifi: undefined, opnsense: {url: "https://o", certificate: HOSTILE, cards: []}})});
    await opn.click({do: "back"});
    safe(opn);
    for (const more of [{why: HOSTILE}, {fails: [HOSTILE]}, {limit: true, why: HOSTILE}, {limit: true, notes: [HOSTILE]},
      {limit: true, changes: [{...change, text: HOSTILE}]}]) {
      const page = await open({state: setup({jobs, alerts: {}}), "setup/dry": run({kind: "failed", ...more})});
      await page.press("Try it");
      safe(page);
    }
    safe(await panelWith(run({kind: "waiting", applied: false, changes: [{...change, text: HOSTILE}]})));
    const page = await panelWith(run());
    for (const kind of ["map", "text"]) {
      page.answers.settings = {groups: [{name: "Runs", fields: [{...fields[0].fields[2], kind, value: HOSTILE}]}]};
      await page.click({tab: "adv"});
      safe(page);
    }
    Object.assign(page.answers, {settings: {groups: fields}, check: run({notes: [HOSTILE]})});
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    await page.press("Check changes");
    safe(page);
    const refused = {status: 400, error: HOSTILE};              // an error can hold a server's words
    const site = await open({state: setup(), "setup/site": refused});
    await site.click({do: "back"});
    site.find("site").value = "halle";
    await site.click({do: "next"});
    safe(site);
    const key = await open({state: setup({unifi: undefined}), "setup/unifi": {...refused, field: "unifi.url"}});
    await key.click({do: "try-unifi"});
    safe(key);
    const saves = await panelWith(run());
    Object.assign(saves.answers, {settings: {groups: fields}, check: refused, save: refused});
    await saves.click({tab: "adv"});
    await saves.type({key: "unifi.site"}, "halle");
    await saves.press("Check changes");
    safe(saves);
    saves.answers.check = run();
    await saves.press("Check changes");
    assert.ok(!saves.html.includes("&lt;img"));
    await saves.press("Save");
    safe(saves);
    saves.answers.settings = {groups: [{name: "Runs", fields: [{...fields[0].fields[2], kind: "pick", value: HOSTILE}]}]};
    await saves.press("Discard");
    await saves.click({tab: "adv"});
    safe(saves);
  },

  async "Advanced reads the settings again after signing out"() {
    const page = await panelWith(run());
    page.answers.settings = {groups: fields};
    page.answers.signin = {session: "abc"};
    await page.click({tab: "adv"});
    assert.ok(page.find("f-unifi_site"));
    page.answers.signout = () => { page.answers.state = {screen: "signin"}; return {}; };
    await page.click({do: "signout"});
    assert.match(page.text, /Sign in/);
    page.answers.state = state(run());
    await page.click({do: "signin"});
    assert.match(page.text, /Everything is in sync/);
    await page.click({tab: "adv"});
    assert.ok(page.find("f-unifi_site"));
    assert.doesNotMatch(page.text, /Loading/);
    assert.equal(page.sent("settings").length, 2);
    assert.equal(page.sent("history").length, 2);
    await page.type({key: "unifi.site"}, "halle");
    page.answers.state = {screen: "signin"};        // signed out by the panel, with something typed
    await page.timer();
    page.answers.state = state(run());
    await page.click({do: "signin"});
    await page.click({tab: "adv"});
    assert.equal(page.sent("settings").length, 3);
    await page.press("Discard");
    await page.type({key: "unifi.site"}, "halle");
    await page.click({do: "signout"});              // what was typed is for nobody else
    page.answers.state = state(run());
    await page.click({do: "signin"});
    await page.click({tab: "adv"});
    assert.match(page.text, /No unsaved changes/);
  },
  async "a setting set on the container can't be changed"() {
    const page = await panelWith(run()), f = {help: "", choices: [], locked: "X is set on the container."};
    page.answers.settings = {groups: [{name: "Runs", fields: [{...f, key: "unifi.site", label: "Site", kind: "text", value: "default"},
      {...f, key: "unifi.api_key", label: "Key", kind: "secret", set: true},
      {...f, key: "run.apply", label: "Make changes", kind: "bool", value: true}]}]};
    await page.click({tab: "adv"});
    for (const id of ["f-unifi_site", "f-run_apply"]) assert.match(page.find(id).tag, / disabled/);
    assert.doesNotMatch(page.html, /data-(open|drop)=/);
    assert.match(page.text, /X is set on the container/);
  },
  async "OPNsense's keys can only be replaced, and the Wi-Fi networks have room for several lines"() {
    const page = await panelWith(run()), f = {label: "x", help: "", choices: []};
    page.answers.settings = {groups: [{name: "Runs", fields: [{...f, key: "opnsense.key", kind: "secret", set: true},
      {...f, key: "opnsense.secret", kind: "secret", set: true}, {...f, key: "wifi.networks", kind: "map", value: ""},
      {...f, key: "aliases.groups", kind: "lines", value: ""}, {...f, key: "max_changes", kind: "number", value: "5"}, {...f, key: "run.minutes", kind: "number", value: "10"}]}]};
    await page.click({tab: "adv"});
    assert.doesNotMatch(page.html, /data-drop=/);
    for (const id of ["f-wifi_networks", "f-aliases_groups"]) assert.match(page.find(id).tag, /^<textarea/);
    assert.match(page.find("f-max_changes").tag, /type="number" inputmode="numeric"/);
    assert.match(page.find("f-run_minutes").tag, /type="text" inputmode="decimal"/);
    assert.match(page.text, / SYNC_INTERVAL \(seconds\) /);
  },
  async "a choice that is none of the listed ones is shown as it is"() {
    const page = await panelWith(run()), pick = {key: "names.name_from", label: "From", help: "", kind: "pick", choices: [["host", "Host name"]]};
    for (const [value, first] of [["hostname", "<option selected disabled>hostname</option>"], ["host", '<option value="host" selected>']]) {
      page.answers.settings = {groups: [{name: "Names", fields: [{...pick, value}]}]};
      await page.click({tab: "adv"});
      assert.equal(page.html.match(/data-key="names.name_from"[^>]*>(<option[^>]*>(?:hostname<\/option>)?)/)[1], first);
    }
  },
  async "a click on a secret's name presses nothing"() {
    const page = await panelWith(run());
    page.answers.settings = {groups: fields};
    await page.click({tab: "adv"});
    assert.doesNotMatch(page.html, /<label [^>]*for="f-unifi_api_key"/);
    assert.match(page.find("f-unifi_api_key").tag, /aria-label="Replace Key"/);
    assert.match(page.html, /<label for="f-unifi_site"/);
    page.find("g-0").focus();
    await page.click({open: "unifi.api_key"});
    assert.equal(page.focused, "f-unifi_api_key");
    assert.match(page.html, /<label for="f-unifi_api_key"/);
    await page.type({key: "unifi.api_key"}, "x");
    await page.press("Discard");
    page.find("g-0").focus();
    await page.click({drop: "unifi.api_key"});
    assert.equal(page.focused, "f-unifi_api_key");              // its own button is gone
  },
  async "a group shows that something in it is changed, and leaving asks first"() {
    const page = await panelWith(run()), dot = () => /class="chg"/.test(page.html.match(/id="g-0".*?<\/button>/)[0]);
    page.answers.settings = {groups: fields};
    await page.click({tab: "adv"});
    assert.deepEqual([dot(), page.leave()], [false, false]);
    await page.type({key: "unifi.site"}, "halle");
    assert.deepEqual([dot(), page.leave()], [true, true]);
    await page.type({key: "unifi.site"}, "default");
    assert.deepEqual([dot(), page.leave()], [false, false]);
  },
  async "a key typed and erased again is no change, one removed is"() {
    const page = await panelWith(run());
    Object.assign(page.answers, {settings: {groups: fields}, check: run()});
    await page.click({tab: "adv"});
    await page.click({open: "unifi.api_key"});
    await page.type({key: "unifi.api_key"}, "x");
    assert.match(page.text, /1 setting not saved yet/);
    await page.type({key: "unifi.api_key"}, "");
    assert.match(page.text, /No unsaved changes/);
    await page.type({key: "unifi.api_key"}, "x");
    await page.press("Discard");
    assert.match(page.text, /No unsaved changes/);
    await page.click({drop: "unifi.api_key"});
    assert.match(page.text, /Will be removed/);
    await page.click({open: "unifi.api_key"});      // not removed after all
    assert.match(page.text, /No unsaved changes/);
    await page.type({key: "unifi.api_key"}, "x");
    await page.press("Discard");
    await page.click({drop: "unifi.api_key"});
    await page.click({do: "check"});
    assert.deepEqual(page.sent("check"), [{values: {"unifi.api_key": ""}}]);
  },
  async "what a check found, by whether the runs will make changes"() {
    for (const [now, wanted, text] of [[true, false, /1 change would be waiting/], [true, undefined, /The next run would make 1 change/],
      [false, true, /The next run would make 1 change/], [false, undefined, /1 change would be waiting/]]) {
      const page = await panelWith(run(), {apply: now});
      page.answers.settings = {groups: [{name: "Runs", fields: [{...fields[0].fields[0], value: now}, fields[0].fields[2]]}]};
      page.answers.check = run({kind: "waiting", changes: [change]});
      await page.click({tab: "adv"});
      await page.type({key: "unifi.site"}, "halle");
      if (wanted !== undefined) await page.type({key: "run.apply"}, "", "change", {type: "checkbox", checked: wanted});
      await page.click({do: "check"});
      assert.match(page.text, text);
      assert.doesNotMatch(page.text, /Not checked:/);
      await page.press("Discard");
      page.answers.check.not_done = ["names"];
      await page.type({key: "unifi.site"}, "halle");
      await page.click({do: "check"});
      assert.match(page.text, /1 change.* Halle Names Not checked: Names\./);
    }
  },
  async "a save that fails says why, also after a check"() {
    const page = await panelWith(run());
    Object.assign(page.answers, {settings: {groups: fields}, check: run({notes: ["Halle"]}), save: {status: 400, error: "The disk is full"}});
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    await page.click({do: "check"});
    assert.match(page.text, /Nothing would change with these settings.*Notes \(1\)/);
    await page.press("Save");
    assert.deepEqual(page.sent("save"), [{values: {"unifi.site": "halle"}}]);
    assert.match(page.text, /The disk is full/);
    await page.type({key: "unifi.site"}, "other");  // what was checked is no longer what would be saved
    assert.match(page.text, /Check changes/);
    assert.doesNotMatch(page.text, /Nothing would change|The disk is full/);
    await page.click({do: "check"});
    await page.press("Discard");
    assert.match(page.text, /No unsaved changes/);
    page.answers.save = {};
    await page.type({key: "unifi.site"}, "halle");
    await page.click({do: "check"});
    const read = page.sent("settings").length;
    await page.press("Save");
    assert.match(page.text, /Saved\. The next run uses the new settings\./);
    assert.match(page.html, /data-do="discard" disabled/);
    assert.equal(page.sent("settings").length, read + 1);
    page.answers.check = run({not_done: ["names"]});
    await page.type({key: "unifi.site"}, "halle");
    assert.match(page.text, /1 setting not saved yet/);
    await page.click({do: "check"});
    assert.match(page.text, /Not everything was checked/);
  },
  async "a refused setting is shown where it is"() {
    const page = await panelWith(run()), url = {key: "unifi.url", label: "Address", help: "", kind: "text", choices: [], value: "u"};
    Object.assign(page.answers, {settings: {groups: [...fields, {name: "Other", fields: [url]}]}, check: {status: 409, error: "A run is going on"}});
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    await page.press("Check changes");
    assert.match(page.text, /A run is going on/);
    page.answers.check = run();
    await page.press("Check changes");
    page.answers.save = {status: 400, error: "Wrong address", field: "unifi.url"};
    await page.press("Save");
    assert.match(page.text, /Other.*Address.*Wrong address/);
    assert.equal(page.focused, "f-unifi_url");
  },
  async "the CA file comes back when it is chosen again"() {
    const tls = {key: "unifi.verify_tls", label: "Check", help: "", kind: "tls", choices: [], value: "/config/ca.pem"};
    const page = await panelWith(run()), pick = value => page.type({key: tls.key}, value, "change", {type: "select-one", tagName: "SELECT"});
    Object.assign(page.answers, {settings: {groups: [{name: "Runs", fields: [tls]}]}, check: {status: 400, error: "No such file", field: tls.key}});
    await page.click({tab: "adv"});
    await pick("true");
    assert.ok(!page.find("f-unifi_verify_tls-file"));
    await pick("file");
    assert.equal(page.find("f-unifi_verify_tls-file").value, "/config/ca.pem");
    assert.match(page.text, /No unsaved changes/);
    tls.value = "true";
    page.answers.settings = {groups: [{name: "Runs", fields: [tls]}]};
    await page.click({tab: "adv"});
    await pick("file");
    assert.equal(page.find("f-unifi_verify_tls-file").value, "");
    await page.press("Check changes");
    assert.deepEqual(page.sent("check"), [{values: {"unifi.verify_tls": ""}}]);
    assert.match(page.find("f-unifi_verify_tls-file").tag, /aria-invalid="true"/);
    assert.doesNotMatch(page.find("f-unifi_verify_tls").tag, /aria-invalid/);
  },
  async "a check that ends at a limit lists the changes"() {
    const page = await panelWith(run());
    Object.assign(page.answers, {settings: {groups: fields}, check: run({kind: "failed", why: "Too many", limit: true, changes: [change], not_done: ["aliases"]})});
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    await page.click({do: "check"});
    assert.match(page.text, /the next run would fail.*Too many.*Halle.*Not checked: Aliases\..*Save anyway/);
  },
  async "what is clicked or typed in keeps the focus"() {
    // draw() writes the page anew and finds the focus again by its id.
    const page = await open({state: setup()});
    const failed = {t: NOW - 60, took: 1, kind: "failed", why: "down", changes: [], more: 0, made: 0, log: ""};
    const pages = [page.html], other = await panelWith(run({notes: ["Halle"]}), {recent: [[NOW - 60, "failed"]]}, [failed]);
    pages.push(other.html);
    const door = await open({state: {screen: "password", new: true}}), unifi2 = await open({state: setup({unifi: undefined})});
    assert.match(unifi2.text, /No API key/);
    pages.push(door.html, unifi2.html);
    other.answers.settings = {groups: fields};
    for (const tab of ["runs", "adv"]) { await other.click({tab}); pages.push(other.html); }
    pages.push((await panelWith(run(), {apply: false})).html);
    pages.push((await open({state: setup({opnsense: {url: "https://o", certificate: "", cards: []}})})).html);
    const logged = await panelWith(run(), {}, [{...failed, log: "x", changes: Array.from({length: 13}, () => change)}]);
    await logged.click({tab: "runs"});
    const checked = await panelWith(run());
    Object.assign(checked.answers, {settings: {groups: fields}, check: run({notes: ["Halle"]})});
    await checked.click({tab: "adv"});
    await checked.type({key: "unifi.site"}, "halle");
    await checked.click({do: "check"});
    const dried = await open({state: setup({jobs, alerts: {ntfy: true}}), "setup/dry": run({notes: ["Halle"]})});
    await dried.press("Try it");
    pages.push(logged.html, checked.html, dried.html);
    await dried.click({do: "back"});
    const forgot = await open({state: {screen: "signin"}});
    await forgot.click({do: "forgot"});
    pages.push(dried.html, forgot.html);
    assert.equal(pages.join("").match(/<summary/g).length, 5);
    for (const [tag] of pages.join("").matchAll(/<summary[^>]*>/g)) assert.match(tag, / id="/);
    let seen = 0;
    for (const [tag] of pages.join("").matchAll(/<(?:button|input|select|textarea)[^>]* data-(?:pick|key|v|filter|group|tab|open|do|ev)="[^>]*>/g)) {
      if (/class="link" data-do="add-admin"/.test(tag)) continue;     // it leads to another page
      assert.match(tag, / id="/);
      seen++;
    }
    assert.ok(seen > 10, String(seen));
    await other.click({tab: "over"});
    other.find("b-pause").focus();
    other.unfold("d-notes");
    other.answers.state.running = "run";
    await other.timer();
    assert.equal(other.focused, "b-pause");
    assert.equal(other.find("d-notes").open, true);
    other.answers.state.paused = true;
    await other.timer();
    await other.click({do: "pause"});               // Resume, disabled meanwhile: found again after it
    assert.equal(other.focused, "b-pause");
    const typed = await open({state: setup({unifi: undefined})});
    typed.find("f-unifi_url").focus();
    typed.find("f-unifi_url").setSelectionRange(2, 3);
    await typed.click({do: "mode"});
    const url = typed.find("f-unifi_url");
    assert.deepEqual([typed.focused, url.selectionStart, url.selectionEnd], ["f-unifi_url", 2, 3]);
  },
};

process.on("unhandledRejection", err => { broken = err; });
let broken;
(async () => {
  let failed = 0;
  for (const [name, test] of Object.entries(CASES)) {
    try { broken = undefined; await test(); if (broken) throw broken; } catch (err) { failed++; console.log(`FAILED ${name}: ${err.stack}`); }
  }
  console.log(`${Object.keys(CASES).length} cases, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
})();
