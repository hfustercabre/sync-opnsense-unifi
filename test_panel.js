// Runs the script of deploy/oci/panel.html in node, on a small stand-in for the browser's page and with canned answers
// of the panel. test_panel.py starts it: node test_panel.js deploy/oci/panel.html
"use strict";
const assert = require("node:assert"), fs = require("node:fs");
const src = fs.readFileSync(process.argv[2], "utf8").split("<script>")[1].split("</script>")[0];
const plain = html => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").replaceAll("&#39;", "'");
const NOW = Math.floor(Date.now() / 60000) * 60 + 10;     // not at a minute's end, when the page is drawn anew

function open(answers, protocol = "https:") {
  const calls = [], handlers = {}, timers = [];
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
      if (what === ".save") return {set outerHTML(v) { html = html.slice(0, html.indexOf('<div class="save">')) + v + "</section></div>"; }};
      return null;
    },
    querySelectorAll: () => opened.map(id => ({id})), addEventListener: (name, f) => { handlers[name] = f; }};
  const fetch = async (url, options) => {
    const what = url.slice("/api/".length), body = options.body && JSON.parse(options.body);
    calls.push([what, body]);
    let answer = typeof answers[what] === "function" ? answers[what](body) : answers[what] ?? {};
    if (answer === "down") throw new TypeError("no connection");
    answer = JSON.parse(JSON.stringify(answer));
    const status = answer.status || 200;
    return {ok: status < 400, status, json: async () => { if (answer === "no JSON") throw new SyntaxError(answer); return answer; }};
  };
  new Function("document", "fetch", "location", "setTimeout", "addEventListener", src)(
    document, fetch, {protocol}, (f, ms) => timers.push([f, ms]), (name, f) => { handlers[name] = f; });
  const settle = async () => { for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r)); };
  const page = {
    answers, calls, find, settle, sent: what => calls.filter(c => c[0] === what).map(c => c[1]),
    get html() { return html; }, get text() { return plain(html); }, get draws() { return draws; },
    get focused() { return active?.id; }, unfold(id) { opened = [id]; },
    async click(dataset) {                          // only what is on the page and can be clicked
      const [[key, value]] = Object.entries(dataset), tag = html.match(new RegExp(`<button[^>]* data-${key}="${value}"[^>]*>`))?.[0];
      assert.ok(tag && !/ disabled[ >]/.test(tag), `no button to click: ${key}=${value}`);
      handlers.click({target: {closest: () => ({dataset})}, preventDefault() {}}); await settle();
    },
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
    leave() { let asks = false; handlers.beforeunload({preventDefault() { asks = true; }}); return asks; },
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
    await page.click({do: "back"});
    await page.click({do: "redo-opn"});
    answers["setup/opnsense"] = {status: 400, error: "Refused"};
    await page.click({do: "try-opn"});
    assert.match(page.text, /Refused/);
    await page.click({do: "back"});
    assert.doesNotMatch(page.text, /Refused/);
  },
  async "new devices are ticked once a local admin can read names"() {
    const answers = {state: setup({...NO_NAMES, jobs, alerts: {ntfy: false, token: false, joins: false, hc: false}}),
      "setup/unifi"() { answers.state = setup({unifi: {...unifi, admin: true}, jobs, alerts: {ntfy: false, token: false, joins: false, hc: false}}); return {}; }};
    const page = await open(answers);
    await page.click({do: "back"});
    assert.ok(!page.find("f-joins").checked);
    await page.click({do: "back"});
    await page.click({do: "back"});
    await page.click({do: "redo-unifi"});
    await page.click({do: "try-unifi"});
    await page.click({do: "next"});
    await page.click({do: "jobs"});
    assert.ok(page.find("f-joins").checked);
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
    }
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
    assert.match(page.text, /port 11443, a self-hosted Network Application 8443\./);
    await page.click({do: "mode"});
    assert.ok(page.find("f-unifi_api_key") && !page.find("f-unifi_username"));
    assert.match(page.text, /port 11443\./);
    await page.type({v: "unifi.api_key"}, "k");
    await page.click({do: "try-unifi"});
    await page.click({do: "redo-unifi"});
    await page.click({do: "mode"});
    assert.equal(page.find("f-unifi_api_key").value, "");
    await page.click({do: "back"});
    await page.click({do: "back"});
    await page.click({do: "redo-opn"});
    for (const k of ["key", "secret"]) await page.type({v: "opnsense." + k}, "x");
    await page.click({do: "try-opn"});
    await page.click({do: "redo-opn"});
    assert.deepEqual(["key", "secret"].map(k => page.find("f-opnsense_" + k).value), ["", ""]);
  },
  async "cards are typed where OPNsense lists none"() {
    const page = await open({state: setup({opnsense: {url: "https://o", certificate: "", cards: []}})});
    await page.type({v: "cards"}, " igb1, igb2 ,");
    await page.click({do: "jobs"});
    assert.deepEqual(page.sent("setup/jobs")[0].parents, ["igb1", "igb2"]);
  },
  async "a dry run that fails says why, and one is made after Alerts"() {
    const answers = {state: setup({jobs}), "setup/alerts"() { answers.state = setup({jobs, alerts: {}}); return {}; },
      "setup/dry": run({kind: "failed", why: "", fails: ["Halle"]})};
    const page = await open(answers);
    await page.click({do: "alerts"});
    await page.timer();                             // follow()'s own
    await page.timer();
    assert.equal(page.sent("setup/dry").length, 1);
    assert.match(page.text, /The dry run failed.*Halle/);
    await page.press("Try again");
    assert.equal(page.sent("setup/dry").length, 2);
  },

  async "the password is typed twice, with the log's code"() {
    const page = await open({state: {screen: "signin"}, password() { page.answers.state = state(run()); return {}; }, history: entries});
    await page.click({do: "forgot"});
    assert.equal(page.sent("code").length, 1);
    await page.type({v: "code"}, "ABCD-EFGH");
    await page.type({v: "password"}, "one");
    await page.type({v: "again"}, "two");
    await page.press("Save password");
    assert.match(page.text, /The two passwords differ/);
    assert.equal(page.sent("password").length, 0);
    await page.type({v: "again"}, "one");
    await page.press("Save password");
    assert.deepEqual(page.sent("password"), [{code: "ABCD-EFGH", password: "one"}]);
    assert.match(page.text, /Everything is in sync/);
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
  },
  async "signed out meanwhile: the sign-in, without an error"() {
    const page = await panelWith(run());
    page.answers.pause = () => { page.answers.state = {screen: "signin"}; return {status: 401, error: "Sign in first."}; };
    await page.press("Pause");
    assert.match(page.text, /Sign in/);
    assert.doesNotMatch(page.text, /Sign in first/);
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
  },
  async "a run past a limit is named for what it does"() {
    const last = run({kind: "failed", limit: true, applied: false});
    for (const [apply, label, not] of [[true, "Allow this once", "Make these changes anyway"], [false, "Make these changes anyway", "Allow this once"]]) {
      const page = await panelWith(last, {apply});
      assert.ok(page.text.includes(label) && !page.text.includes(not), page.text);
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
  },
  async "Pause and Resume send what they say"() {
    for (const [paused, label] of [[false, "Pause"], [true, "Resume"]]) {
      const page = await panelWith(run(), {paused});
      await page.press(label);
      assert.deepEqual(page.sent("pause"), [{on: !paused}]);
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
    const cards = [{id: "igb1", text: HOSTILE, on: true, vlans: []}, {id: "igb2", text: "igb2", on: true, vlans: [HOSTILE]}];
    for (const which of [0, 1]) safe(await open({state: setup({opnsense: {url: "https://o", certificate: "", cards: [cards[which]]}})}));
    for (const more of [{sites: [["default", HOSTILE], ["halle", "Halle"]]}, {sites: [["default", HOSTILE]]}, {certificate: HOSTILE}]) {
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
  },
  async "a setting set on the container can't be changed"() {
    const page = await panelWith(run()), f = {help: "", choices: [], locked: "X is set on the container."};
    page.answers.settings = {groups: [{name: "Runs", fields: [{...f, key: "unifi.site", label: "Site", kind: "text", value: "default"},
      {...f, key: "unifi.api_key", label: "Key", kind: "secret", set: true}]}]};
    await page.click({tab: "adv"});
    assert.match(page.find("f-unifi_site").tag, / disabled/);
    assert.doesNotMatch(page.html, /data-(open|drop)=/);
    assert.match(page.text, /X is set on the container/);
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
    await page.click({open: "unifi.api_key"});
    assert.match(page.html, /<label for="f-unifi_api_key"/);
    await page.type({key: "unifi.api_key"}, "x");
    await page.press("Discard");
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
    assert.doesNotMatch(page.text, /Nothing would change/);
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
    Object.assign(page.answers, {settings: {groups: fields}, check: run({kind: "failed", why: "Too many", limit: true, changes: [change]})});
    await page.click({tab: "adv"});
    await page.type({key: "unifi.site"}, "halle");
    await page.click({do: "check"});
    assert.match(page.text, /the next run would fail.*Too many.*Halle/);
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
    await other.click({do: "pause"});               // disabled meanwhile: found again after it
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
