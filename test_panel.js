// Runs the script of deploy/oci/panel.html in node, on a small stand-in for the browser's page and with canned answers
// of the panel. test_panel.py starts it: node test_panel.js deploy/oci/panel.html
"use strict";
const assert = require("node:assert"), fs = require("node:fs");
const src = fs.readFileSync(process.argv[2], "utf8").split("<script>")[1].split("</script>")[0];
const plain = html => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").replaceAll("&#39;", "'");
const NOW = Math.floor(Date.now() / 60000) * 60 + 10;     // not at a minute's end, when the page is drawn anew

function open(answers) {
  const calls = [], handlers = {}, timers = [];
  let html = "", cache = {}, draws = 0, active = null;
  const attr = (tag, name) => tag.match(new RegExp(`\\s${name}="([^"]*)"`))?.[1];
  function find(id) {                               // the part of the page with this id, its value as the page wrote it
    if (cache[id]) return cache[id];
    const i = html.indexOf(` id="${id}"`);
    if (i < 0) return null;
    const start = html.lastIndexOf("<", i), stop = html.indexOf(">", i), tag = html.slice(start, stop + 1);
    const part = {id, tag, value: attr(tag, "value") ?? "", checked: / checked/.test(tag), focus() { active = part; }, scrollIntoView() {},
      set innerHTML(v) { const at = html.indexOf(tag) + tag.length; html = html.slice(0, at) + v + html.slice(at); }};
    if (tag.startsWith("<select")) {
      const options = html.slice(stop, html.indexOf("</select>", stop));
      part.value = (options.match(/value="([^"]*)" selected/) || options.match(/value="([^"]*)"/))[1];
    }
    return cache[id] = part;
  }
  const frame = {set innerHTML(v) { html = v; cache = {}; draws++; active = null; }, get innerHTML() { return html; }};
  const document = {hidden: false, get activeElement() { return active; }, getElementById: id => id === "frame" ? frame : find(id),
    querySelector(what) {
      if (what === ".why") return html.includes('class="why"') ? {} : null;
      if (what === ".save") return {set outerHTML(v) { html = html.slice(0, html.indexOf('<div class="save">')) + v + "</section></div>"; }};
      return null;
    },
    querySelectorAll: () => [], addEventListener: (name, f) => { handlers[name] = f; }};
  const fetch = async (url, options) => {
    const what = url.slice("/api/".length), body = options.body && JSON.parse(options.body);
    calls.push([what, body]);
    let answer = typeof answers[what] === "function" ? answers[what](body) : answers[what] ?? {};
    if (answer === "down") throw new TypeError("no connection");
    answer = JSON.parse(JSON.stringify(answer));
    const status = answer.status || 200;
    return {ok: status < 400, status, json: async () => answer};
  };
  new Function("document", "fetch", "location", "setTimeout", "addEventListener", src)(
    document, fetch, {protocol: "https:"}, (f, ms) => timers.push([f, ms]), () => {});
  const settle = async () => { for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r)); };
  const page = {
    answers, calls, find, settle, sent: what => calls.filter(c => c[0] === what).map(c => c[1]),
    get html() { return html; }, get text() { return plain(html); }, get draws() { return draws; },
    async click(dataset) { handlers.click({target: {closest: () => ({dataset})}, preventDefault() {}}); await settle(); },
    async type(dataset, value, how = "input", more = {}) {
      handlers[how]({target: {dataset, value, type: "text", tagName: "INPUT", ...more}}); await settle();
    },
    async timer() { const [f] = timers.shift(); f(); await settle(); },
    card(title) { return plain(html.split('<div class="job">').find(part => part.includes(`<b>${title}</b>`))); },
  };
  return settle().then(() => page);
}

// What the panel answers.
const change = {job: "names", op: "update", text: "Halle"};
const run = (more = {}) => ({t: NOW - 60, took: 2, kind: "quiet", why: "", changes: [], more: 0, made: 0, limit: false, applied: true,
  planned: true, notes: [], jobs: ["vlans", "names", "wifi"], not_done: [], ...more});
const state = (last, more = {}) => ({screen: "panel", version: "1", now: NOW, running: "", paused: false, next: NOW + 300, problem: "",
  jobs: {vlans: true, names: true, aliases: false, joins: false, wifi: true}, apply: true, last, recent: [[NOW - 60, "quiet"]], rev: 1,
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

const CASES = {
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
  async "a panel that forgot the answers starts the setup again"() {
    const answers = {state: setup({jobs, alerts: {ntfy: false, token: false, joins: false, hc: false}}), "setup/dry": {status: 400, error: "No"}};
    const page = await open(answers);
    assert.match(page.text, /Step 5 of 5/);
    answers.state = {...setup(), setup: {}};
    answers["setup/dry"] = {status: 400, error: "The setup isn't complete."};      // the sign-in lasts longer than the answers
    await page.click({do: "dry"});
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
  },
  async "a setup that starts again asks for the UniFi address and key"() {
    const answers = {state: setup(), "setup/unifi": {status: 400, error: "Fill this in.", field: "unifi.url"}};
    const page = await open(answers);
    await page.click({do: "add-admin"});
    assert.match(page.text, /The API key stays/);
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
    await page.click({do: "dry"});
    await page.click({do: "finish"});
    answers.state = "down";
    await page.click({do: "overview"});
    assert.match(page.text, /Setup done.*The panel doesn't answer/);
  },
  async "a new ntfy address asks for the token again"() {
    const page = await open({state: setup({jobs, alerts: {ntfy: true, token: true, joins: false, hc: false}})});
    await page.click({do: "back"});
    assert.ok(!page.find("f-alerts_ntfy_token"));
    await page.click({open: "alerts.ntfy_url"});
    assert.ok(page.find("f-alerts_ntfy_token"));
    assert.match(page.text, /A new address needs it again/);
  },
  async "the setup's end says when no run can start"() {
    const problem = "SYNC_INTERVAL must be a number";
    const answers = {state: {...setup({jobs, alerts: {}}), minutes: null}, "setup/dry": run({applied: false}),
      "setup/finish"() { answers.state = state(null, {problem, minutes: null}); return {}; }, history: entries};
    const page = await open(answers);
    await page.click({do: "dry"});
    assert.match(page.text, /no runs until it is/);
    await page.click({do: "finish"});
    assert.match(page.text, /Setup done, no runs yet SYNC_INTERVAL must be a number/);
    await page.click({do: "overview"});
    assert.match(page.text, /No runs SYNC_INTERVAL/);
  },
  async "what the setup's end asks for"() {
    for (const [limit, button, body] of [[true, "finish", {apply: true, force: true}], [false, "finish", {apply: true, force: false}],
      [true, "finish-off", {apply: false, force: false}]]) {
      const page = await open({state: setup({jobs, alerts: {}}), "setup/dry": run({kind: limit ? "failed" : "waiting", limit, changes: [change]})});
      await page.click({do: "dry"});
      await page.click({do: button});
      assert.deepEqual(page.sent("setup/finish"), [body]);
    }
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
    draws = page.draws;
    page.answers.state = "down";
    await page.timer();
    await page.timer();
    assert.equal(page.draws, draws + 1);
    assert.match(page.text, /The panel doesn't answer/);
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
      [run({kind: "changed", made: 1, changes: [change]}), {}, "Everything is in sync"],
      [run({kind: "changed", made: 1, changes: [change, {...change, left: 1}]}), {}, "1 change not made"],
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
  async "a run past a limit is named for what it does"() {
    const last = run({kind: "failed", limit: true, applied: false});
    for (const [apply, label, not] of [[true, "Allow this once", "anyway"], [false, "Make these changes anyway", "Allow this once"]]) {
      const page = await panelWith(last, {apply});
      assert.ok(page.text.includes(label) && !page.text.includes(not), page.text);
      await page.click({do: "force"});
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
    assert.match(page.card("Aliases"), /Off/);
    assert.match(page.text, /Notes \(2\)/);
    assert.match((await panelWith(run(), {problem: "Line 3", jobs: {}})).card("Networks"), /Not checked/);
    assert.match((await panelWith(run({kind: "waiting", applied: false, changes: [change]}))).card("Names"), /Halle.* 1 waiting/);
  },
  async "a failed run's changes count as made"() {
    const failed = {t: NOW - 60, took: 2, kind: "failed", why: "down", changes: [change, {...change, text: "Presse", left: 1}], more: 0, made: 1, log: "x"};
    const page = await panelWith(run({kind: "changed", made: 1}), {}, [{t: NOW - 30, kind: "quiet"}, failed]);
    const latest = page.html.split("Latest changes")[1].split("All runs")[0];
    assert.ok(latest.includes("Halle") && !latest.includes("Presse"), latest);
    assert.match(page.text, /Last change /);
    await page.click({tab: "runs"});
    await page.click({filter: "chg"});
    assert.match(page.text, /This run failed/);
    assert.doesNotMatch(page.text, /In sync at/);
  },
  async "names from the servers are only text"() {
    const text = '<img src=x onerror="alert(1)">';
    const entry = {t: NOW - 60, took: 2, kind: "failed", why: text, changes: [{...change, text, lines: [text]}], more: 0, made: 1, log: text};
    const page = await panelWith(run({kind: "failed", why: text, notes: [text, `Wi-Fi '${text}`]}), {}, [entry]);
    assert.ok(!page.html.includes("<img") && page.html.includes("&lt;img"));
    await page.click({tab: "runs"});
    assert.ok(!page.html.includes("<img") && page.html.includes("&lt;img"));
  },

  async "Advanced reads the settings again after signing out"() {
    const page = await panelWith(run());
    page.answers.settings = {groups: fields};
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
    await page.click({do: "discard"});
    await page.click({drop: "unifi.api_key"});
    assert.match(page.text, /Will be removed/);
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
    }
  },
  async "a save that fails says why, also after a check"() {
    const page = await panelWith(run());
    Object.assign(page.answers, {settings: {groups: fields}, check: run({notes: ["Halle"]}), save: {status: 400, error: "The disk is full"}});
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    await page.click({do: "check"});
    assert.match(page.text, /Nothing would change with these settings.*Notes \(1\)/);
    await page.click({do: "save"});
    assert.match(page.text, /The disk is full/);
  },
  async "a check that ends at a limit lists the changes"() {
    const page = await panelWith(run());
    Object.assign(page.answers, {settings: {groups: fields}, check: run({kind: "failed", why: "Too many", limit: true, changes: [change]})});
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    await page.click({do: "check"});
    assert.match(page.text, /the next run would fail.*Too many.*Halle/);
  },
  async "what is clicked or typed in keeps the focus"() {
    // draw() writes the page anew and finds the focus again by its id.
    const page = await open({state: setup()});
    const pages = [page.html], other = await panelWith(run());
    other.answers.settings = {groups: fields};
    for (const tab of ["runs", "adv"]) { await other.click({tab}); pages.push(other.html); }
    let seen = 0;
    for (const [tag] of pages.join("").matchAll(/<(?:button|input|select|textarea)[^>]* data-(?:pick|key|v|filter|group|tab|open)="[^>]*>/g)) {
      if (/data-(tab|group)="[^"]*">(All runs|Turn them on)/.test(tag) || /class="link"/.test(tag)) continue;
      assert.match(tag, / id="/);
      seen++;
    }
    assert.ok(seen > 10, String(seen));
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
