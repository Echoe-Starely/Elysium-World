import assert from "node:assert/strict";

// Keep the browser's normal workspace restoration and World tab handling.
// Only the router responses are controlled, so a blocked read can be held
// indefinitely without depending on machine speed or network timing.
export async function checkWorldRefresh(page, preset, check) {
  const gates = new Map();
  const counts = {};
  const writes = [];
  let revision = "31";
  let panel = "ready";
  let outage = false;
  const rows = [
    {type:"DOMAIN-SUFFIX", payload:"fixture.invalid", proxy:"Test"},
    {type:"MATCH", payload:"", proxy:"DIRECT"},
  ];
  const hold = name => {
    const gate = Promise.withResolvers();
    gates.set(name, gate);
    return () => { gates.delete(name); gate.resolve(); };
  };
  const path = "**/api/v1/world/**";
  const text = label => page.locator(".world-view").getByText(label, {exact:true}).filter({visible:true}).first();
  const tab = label => page.locator(".world-view .os-tabs__list").getByText(label, {exact:true});
  const menu = async label => {
    // Older builds have a rules tab. On current builds, use the panel shortcut
    // explicitly so the home page's identically named mode is never changed.
    if (label === "规则" && !(await tab(label).count())) {
      await tab("控制面板").click();
      return page.getByRole("button", {name:"规则", exact:true}).click();
    }
    const back = page.getByRole("button", {name:"返回控制面板", exact:true});
    if (label === "控制面板" && await back.isVisible()) return back.click();
    return tab(label).click();
  };
  const rules = page.locator(".world-rule-row");
  const input = page.getByLabel("订阅名称 1", {exact:true});
  const read = async route => {
    const request = route.request(), url = new URL(request.url());
    const endpoint = url.pathname.split("/").at(-1);
    const source = url.searchParams.get("source");
    if (request.method() !== "GET" && endpoint !== "config") writes.push(endpoint);
    counts[endpoint] = 1 + (counts[endpoint] ?? 0);
    const state = {schemaVersion:1, profile:"Elysium", revision, enabled:true, active:true, safeMode:false, mode:"rule"};
    if (gates.has(endpoint)) await gates.get(endpoint).promise;
    const reply = json => route.fulfill({json});
    if (outage && (endpoint === "sources" || endpoint === "status")) {
      return route.fulfill({status:503,json:{}});
    }
    if (endpoint === "status") return reply(state);
    if (endpoint === "sources") return reply({schemaVersion:1, profiles:["Elysium","one","two","three","four"]
      .map((name,i) => ({name,active:i===0,revision,kind:"yaml",nodes:1,groups:1,status:"ready"}))});
    if (endpoint === "config") return reply({schemaVersion:2,kind:"yaml",source,revision,content:preset});
    if (endpoint === "dashboard") {
      if (panel === "failed") return route.fulfill({status:503,json:{error:"world_unavailable"}});
      return reply({...state, active:panel!=="offline", revision:panel==="old" ? "29" : revision,
        groups:[{name:"Test",type:"Selector",now:"DIRECT",all:[{name:"DIRECT"}]}],
        rules:panel==="missing" ? undefined : panel==="ready" ? rows : []});
    }
    return route.abort();
  };
  const resume = async endpoint => {
    const response = page.waitForResponse(r => r.url().endsWith("/world/" + endpoint));
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await response;
    await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
  };
  await page.route(path, read);
  try {
    await menu("主页");
    const profilesReady = hold("sources"), panelReady = hold("dashboard");
    await page.reload();
    await text("运行中").waitFor();
    assert.equal(await page.locator(".world-switch").getAttribute("aria-checked"), "true");
    await menu("规则");
    await page.locator(".world-rule-search").waitFor();
    assert.doesNotMatch(await page.locator(".world-rule-panel").innerText(), /0 条|没有可显示/);
    await menu("控制面板");
    await menu("规则");
    panelReady();
    await text("fixture.invalid").waitFor();
    assert.equal(counts.dashboard, 1);
    assert.equal(await rules.count(), 2);
    await check("rules");
    profilesReady();

    const configReady = hold("config");
    const pending = page.waitForRequest(r => r.url().includes("/world/config?"));
    await menu("订阅");
    await pending;
    await menu("主页");
    await menu("订阅");
    configReady();
    await input.fill("draft-name");
    for (const label of ["主页","规则","控制面板"]) {
      await menu(label);
      await menu("订阅");
      assert.equal(await input.inputValue(), "draft-name");
      assert.equal(await text("正在读取预设…").count(), 0);
    }
    assert.equal(counts.config, 1, "returning to an unchanged editor refetched its secrets");
    assert.equal(await page.evaluate(() => /draft-name|https:\/\/a\.example/.test(JSON.stringify([localStorage,sessionStorage]))), false);
    revision = "32";
    await resume("sources");
    await text("重新读取并放弃草稿").waitFor();
    assert.equal(await input.inputValue(), "draft-name");
    await text("重新读取并放弃草稿").click();
    await page.waitForFunction(() => document.querySelector('[aria-label="订阅名称 1"]')?.value === "A");
    await menu("规则");
    await text("fixture.invalid").waitFor();
    for (panel of ["failed", "old", "offline", "missing"]) {
      await resume("dashboard");
      assert.equal(await rules.count(), 2, "unconfirmed response replaced current rules: " + panel);
      assert.doesNotMatch(await page.locator(".world-rule-panel").innerText(), /0 条|没有可显示/);
    }
    panel = "empty";
    await resume("dashboard");
    await text("当前没有可显示的规则。").waitFor();
    assert.equal(await rules.count(), 0);
    panel = "ready";
    await resume("dashboard");
    await text("fixture.invalid").waitFor();
    await page.getByLabel("搜索规则").fill("unmatched");
    await text("没有匹配的规则。").waitFor();
    await page.getByLabel("搜索规则").clear();
    for (let n=0; n<5; n++) {
      await page.reload();
      await text("fixture.invalid").waitFor();
      assert.equal(await rules.count(), 2);
    }
    await menu("主页");
    const power = page.getByRole("switch", {name:"启用 World"});
    const feedback = page.locator(".world-feedback:visible");
    const poll = async () => {
      const profiles = page.waitForResponse(r => r.url().endsWith("/world/sources"));
      await resume("status");
      await profiles;
      await page.evaluate(() => new Promise(done => requestAnimationFrame(() => done())));
    };
    outage = true;
    for (let i=1; i<=3; i++) {
      await poll();
      assert.equal(await power.getAttribute("aria-checked"), "true");
      assert(await power.isDisabled());
      if (i < 3) assert.equal(await feedback.count(), 0, "background read reported an unconfirmed user action");
      else assert.match(await feedback.innerText(), /上次确认/);
    }
    outage = false;
    await poll();
    assert(await power.isEnabled());
    assert.equal(await feedback.count(), 0);
    assert.deepEqual(writes, []);
  } finally {
    for (const gate of gates.values()) gate.resolve();
    await page.unroute(path, read);
  }
}
