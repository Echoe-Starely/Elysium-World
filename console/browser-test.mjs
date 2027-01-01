import assert from "node:assert/strict";
import { checkWorldRefresh } from "./refresh-checks.mjs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { writeFileSync } from "node:fs";

const host = resolve(process.argv[2]);
const output = fileURLToPath(new URL("../.tmp/", import.meta.url));
const fromHost = createRequire(join(host, "package.json"));
const { chromium } = fromHost("playwright");
const { parse } = fromHost("yaml");
const { preview } = await import(pathToFileURL(fromHost.resolve("vite")));
const { routerFixture } = await import(pathToFileURL(join(host, "tests/router-fixture.mjs")));

// Exercise the actual module's timers. Start after the ecosystem's own read.
async function checkStatusRecovery(page, running) {
  const power = page.getByRole("switch", {name:"启用 World"});
  const label = page.locator(".world-run-state strong");
  const warning = page.locator(".world-feedback:visible");
  const appearance = () => power.evaluate(button => {
    const style = getComputedStyle(button);
    return [button.getAttribute("aria-checked"), style.backgroundColor, style.justifyContent, style.opacity];
  });
  await power.waitFor();
  const before = await appearance();
  assert.equal(before[0], "true");
  const path = "**/api/v1/world/status";
  const readings = [
    {status:503, json:{}},
    {json:{...running, enabled:false}}, // inconsistent snapshot
    {body:"invalid JSON"},
    {json:running},
    {json:{...running, active:false}}, // configured on, core not ready
    {status:503, json:{}}, // disable accepted, confirmation still missing
    {json:{...running, enabled:false, active:false, profile:null}},
    {json:running},
  ];
  let count = 0, commands = 0;
  const read = route => route.fulfill(readings[count++] ?? {json:running});
  const action = "**/api/v1/world/action";
  const disable = route => {
    assert.deepEqual(route.request().postDataJSON(), {action:"disable"});
    commands++;
    return route.fulfill({json:{schemaVersion:1,task:null}});
  };
  await page.route(path, read);
  await page.route(action, disable);
  try {
    for (let i=0; i<readings.length; i++) {
      const response = page.waitForResponse(r => r.url().endsWith("/world/status"),
        {timeout:[1,2,6].includes(i) ? 4500 : 12000});
      if (i === 5) await power.press("Space");
      await response;
      assert.equal(count, i+1);
      if (i === 0 || i === 5) {
        await page.locator('.world-run-state[aria-busy=true] .world-switch:disabled').waitFor();
        await warning.waitFor({state:"hidden"});
      }
      if (i === 2) await warning.filter({hasText:"上次确认"}).waitFor();
      if (i === 3) await page.locator(".world-switch:enabled").waitFor();
      if (i >= 4) await label.getByText(["已启用，内核未运行","已启用，内核未运行","已关闭","运行中"][i-4],{exact:true}).waitFor();
      if (i === 6) assert.equal(await power.getAttribute("aria-checked"), "false");
      else assert.deepEqual(await appearance(), before);
      assert.equal(await warning.count(), i === 2 ? 1 : 0);
      if (i < 4) assert.equal(await label.innerText(), "运行中");
    }
    assert.equal(commands, 1);
  } finally {
    await page.unroute(action, disable);
    await page.unroute(path, read);
  }
}

const server = await preview({ root: join(host,"apps/console"), configFile:false,
  preview:{ host:"127.0.0.1", port:0, strictPort:true } });
let browser;
try {
  browser = await chromium.launch({ headless:true, executablePath:process.env.CHROME_PATH || undefined });
  const url = "http://127.0.0.1:" + server.httpServer.address().port + "/#ecosystem";
  for (const width of [1440,390]) for (const theme of ["light","dark"]) {
    const page = await browser.newPage({viewport:{width,height:width === 390 ? 844 : 960},colorScheme:theme,reducedMotion:"reduce"});
    page.setDefaultTimeout(5500);
    const errors = [];
    const router = routerFixture();
    const old = { name:"Elysium-01", active:true, kind:"yaml", revision:"7", nodes:2, groups:8, status:"ready" };
    const profiles = [old];
    const yaml = new Map([[old.name, "mode: rule\nrules: []\n"]]);
    const updates = [], writes = [];
    const selections = new Map();
    const groupMembers = group => group.use
      ? Array.from({length:group.name === "A节点" ? 63 : 4}, (_, i) => `${group.name} 节点 ${i + 1}`)
      : (group.proxies || []);
    let failed = false, rejectImport = false, pendingReceipt;
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/*", async route => {
      const req = route.request(), u = new URL(req.url());
      if (u.hostname !== "127.0.0.1") return route.abort();
      if (u.pathname === "/assets/elysium-world.js") return route.fulfill({path:join(output,"elysium-world.js"),contentType:"text/javascript"});
      if (!u.pathname.startsWith("/api/v1/world/")) return router.handle(route);
      const path = u.pathname.split("/").at(-1);
      if (req.method() === "POST" && path !== "config") writes.push(path);
      const source = u.searchParams.get("source");
      const profile = profiles.find(p=>p.name === source);
      const active = profiles.find(p=>p.active);
      const reply = json => route.fulfill({json});
      const task = receipt => reply({schemaVersion:1,task:{id:"1",action:path,profile:"Elysium",state:"succeeded",error:null,receipt}});
      if (req.method() === "POST") assert.equal(req.headers()["x-elysium-csrf"],router.api["auth/session"].csrfToken);
      switch (path) {
        case "status": return reply({...router.api["world/status"],profile:active.name,revision:active.revision});
        case "sources": return reply({schemaVersion:1,profiles});
        case "config": return reply({schemaVersion:2,kind:"yaml",source,revision:profile.revision,content:yaml.get(source)});
        case "validate": return reply({valid:!!parse(req.postData())});
        case "import": {
          assert.equal(source,"Elysium");
          assert.equal(u.searchParams.get("refresh"), "1");
          assert.equal(u.searchParams.get("revision"),profile?.revision ?? null);
          if (rejectImport) return reply({schemaVersion:1,task:{
            id:"2",action:path,profile:source,state:"failed",error:"world_provider_unavailable",
          }});
          const text = req.postData(), doc = parse(text);
          const revision = String(Number(profile?.revision ?? 0)+1);
          const next = {name:source,active:profile?.active ?? false,revision,kind:"yaml",groups:doc["proxy-groups"].length,nodes:doc.proxies.length,status:"ready"};
          if (profile) Object.assign(profile,next); else profiles.push(next);
          yaml.set(source,text);
          updates.push(revision);
          writeFileSync(join(output,"example-"+revision+".yaml"),text);
          pendingReceipt = {source,revision,refresh:{sourceChanged:true,
            providersChecked:Object.keys(doc["proxy-providers"]).length,
            providersChanged:!failed,providersFailed:failed?["B"]:[]}};
          return reply({schemaVersion:1,task:{
            id:"1",action:"import",profile:source,state:"accepted",error:null,
          }});
        }
        case "task": {
          if (req.method() === "GET") {
            assert.ok(pendingReceipt);
            const receipt = pendingReceipt;
            pendingReceipt = undefined;
            return task(receipt);
          }
          const data=req.postDataJSON();
          const current=profiles.find(p=>p.name===data.source);
          assert.equal(data.revision,current.revision);
          if (data.action === "apply") {
            for(const p of profiles) p.active=p===current;
            return task({source:data.source});
          }
          assert.equal(data.action,"refreshResources");
          updates.push(data.revision);
          return task({refresh:{sourceChanged:false,providersChecked:Object.keys(parse(yaml.get(data.source))["proxy-providers"]).length,
            providersChanged:!failed,providersFailed:failed?["B"]:[]}});
        }
        case "action": {
          const data=req.postDataJSON();
          assert.equal(data.action,"select");
          const doc=parse(yaml.get(active.name));
          const group=(doc["proxy-groups"] ?? []).find(item=>item.name===data.group);
          assert.ok(group, `unknown group ${data.group}`);
          assert.ok(groupMembers(group).includes(data.target), `invalid member ${data.target} for ${data.group}`);
          selections.set(data.group,data.target);
          return reply({schemaVersion:1,task:null,receipt:{active:active.name,group:data.group,member:data.target,generation:1}});
        }
        case "dashboard": {
          const doc = parse(yaml.get(active.name));
          const groups = (doc["proxy-groups"] ?? []).map(group => {
            const names = groupMembers(group);
            return { name:group.name, type:"Selector", now:selections.get(group.name) ?? names[0], all:names.map(name=>({name})) };
          });
          return reply({schemaVersion:1,active:true,profile:active.name,revision:active.revision,groups});
        }
        default: return route.fulfill({status:404,json:{}});
      }
    });
    const text = label => page.getByText(label,{exact:true}).filter({visible:true}).first();
    const field = label => page.getByLabel(label,{exact:true});
    const groupCard = name => page.locator(".world-native-group").filter({has: page.getByRole("heading",{name,exact:true})});
    const check = async name => {
      const overflow = await page.evaluate(()=>document.documentElement.scrollWidth - window.innerWidth);
      assert.ok(overflow <= 1, "overflow "+overflow);
      await page.screenshot({path:join(output,width+"-"+theme+"-"+name+".png"), fullPage:true});
    };
    const dashboardLayout = async expected => {
      await page.waitForFunction(() => {
        const grid = document.querySelector(".world-native-dashboard");
        return grid && (grid.dataset.packed === "true" || getComputedStyle(grid).getPropertyValue("--world-group-columns").trim() === "1");
      });
      const layout = await page.locator(".world-native-dashboard").evaluate(grid => {
        const root = grid.getBoundingClientRect();
        return [...grid.children].map(slot => {
          const rect = slot.getBoundingClientRect();
          return {
            column: slot.dataset.column,
            top: rect.top - root.top,
            bottom: rect.bottom - root.top,
            left: rect.left - root.left,
            right: rect.right - root.left,
          };
        });
      });
      assert.equal(layout.length, expected);
      return layout;
    };
    try {
      await page.goto(url);
      await text("打开 World").click();
      if (width === 390 && theme === "dark") {
        await checkStatusRecovery(page, {...router.api["world/status"],profile:old.name,revision:old.revision});
        assert.deepEqual(writes, []);
      }
      await text("订阅").click();
      await page.locator(".world-yaml-editor").waitFor();
      await text("Elysium.yaml").click();
      await page.locator('.world-view .theme-tools button[value="'+theme+'"]').first().click();
      await field("订阅名称 1").fill("A");
      await page.keyboard.press("Tab");
      assert.ok(await field("订阅链接 1").evaluate(el=>el===document.activeElement));
      await field("订阅链接 1").fill("https://a.example/sub");
      await check("single");
      writes.length = 0;
      await text("保存并更新节点").click();
      await page.getByText(/World 正在后台保存预设并更新节点/).filter({visible:true}).waitFor();
      await check("saving");
      await text("更新节点列表").waitFor();
      assert.deepEqual(writes, ["import"]);
      await text("启用配置").click();
      await page.locator(".world-preset").getByText("当前使用").waitFor();
      await text("控制面板").click();
      await text("A节点").waitFor();
      assert.equal(await page.locator(".world-group-slot").count(),6);
      const single = await dashboardLayout(6);
      if (width > 1060) {
        const left = single.filter(row => row.column === "0");
        const right = single.filter(row => row.column === "1");
        assert.ok(left.length >= 1 && right.length >= 4, "tall subscription card did not move small groups into the right column");
        const leftBottom = Math.max(...left.map(row => row.bottom));
        const rightBottom = Math.max(...right.map(row => row.bottom));
        assert.ok(Math.abs(leftBottom - rightBottom) <= Math.max(...single.map(row => row.bottom - row.top)) + 1,
          "masonry columns are visibly unbalanced");
      } else {
        assert.ok(single.every(row => row.column === undefined));
        assert.ok(single.every((row, index) => index === 0 || row.top >= single[index - 1].bottom - 1));
      }
      await groupCard("A节点").locator(".world-member-select").filter({has: page.getByText("A节点 节点 2",{exact:true})}).click();
      await page.waitForTimeout(120);
      await groupCard("全部").getByText("DIRECT",{exact:true}).click();
      await page.waitForTimeout(120);
      assert.equal(selections.get("A节点"),"A节点 节点 2");
      assert.equal(selections.get("全部"),"DIRECT");
      await text("订阅").click();
      await text("添加订阅").click();
      await field("订阅名称 2").fill("B");
      await field("订阅链接 2").fill("https://b.example/sub");
      await text("添加订阅").click();
      await field("移除订阅 3").click();
      await text("添加落地 IP").click();
      await field("IP 或域名").fill("192.0.2.3");
      await field("端口").fill("1080");
      await field("账号").fill("test");
      await field("密码").fill("example");
      await check("chain");
      failed = true;
      writes.length = 0;
      await text("保存并更新节点").click();
      await page.getByText(/预设已保存.*更新失败的列表.*B/).filter({visible:true}).waitFor();
      failed = false;
      await text("更新节点列表").waitFor();
      assert.deepEqual(writes, ["import"]);
      await text("更新节点列表").click();
      await text("控制面板").click();
      await text("B节点").waitFor();
      assert.deepEqual(writes, ["import", "task"]);
      assert.equal(await page.locator(".world-group-slot").count(),8);
      assert.equal(await groupCard("A节点").locator(".world-member-select").filter({has: page.getByText("A节点 节点 2",{exact:true})}).getAttribute("aria-pressed"),"true");
      assert.equal(await groupCard("全部").locator(".world-member-select").filter({has: page.getByText("DIRECT",{exact:true})}).getAttribute("aria-pressed"),"true");
      const multiple = await dashboardLayout(8);
      if (width > 1060) {
        assert.ok(multiple.some(row => row.column === "0") && multiple.some(row => row.column === "1"));
      }
      await check("groups");
      await text("订阅").click();
      await text("Elysium-01").click();
      assert.equal(await page.locator(".world-yaml-editor").inputValue(), yaml.get(old.name));
      await text("Elysium.yaml").click();
      assert.equal(await field("密码").inputValue(),"example");
      failed=true;
      await text("更新节点列表").click();
      await page.getByText(/更新失败的列表.*B/).filter({visible:true}).waitFor();
      assert.deepEqual(updates,["1","2","2","2"]);
      const previous=yaml.get("Elysium");
      rejectImport=true;
      await field("订阅链接 2").fill("https://replacement.example/sub");
      await text("保存并更新节点").click();
      await page.getByText(/provider 下载失败/).filter({visible:true}).waitFor();
      assert.equal(yaml.get("Elysium"),previous);
      assert.equal(await field("订阅链接 2").inputValue(),"https://replacement.example/sub");
      await text("还原草稿").click();
      await text("更新节点列表").waitFor();
      assert.equal(await field("订阅链接 2").inputValue(),"https://b.example/sub");
      assert.ok(await page.evaluate(()=>!JSON.stringify(localStorage).includes("https://b.example")));
      // r1288 inserts these four ranges into the saved source at service startup,
      // without changing its revision. The editor must preserve them after a save.
      await field("移除订阅 2").click();
      rejectImport=false;
      failed=false;
      await text("保存并更新节点").click();
      await text("更新节点列表").waitFor();
      await text("Elysium-01").click();
      const patched=yaml.get("Elysium").replace("  - MATCH,全部", [
        "  - IP-CIDR,91.105.192.0/23,全部,no-resolve",
        "  - IP-CIDR,91.108.56.0/22,全部,no-resolve",
        "  - IP-CIDR,185.76.151.0/24,全部,no-resolve",
        "  - IP-CIDR6,2a0a:f280::/32,全部,no-resolve",
        "  - MATCH,全部",
      ].join("\n")).replace("1.1.1.1/dns-query", "doh.360.cn/dns-query")
        .replace("8.8.8.8/dns-query", "doh.onedns.net/dns-query")+"\n";
      const expected=parse(patched);
      assert.equal(expected.rules.length,27);
      assert.equal(expected["proxy-groups"].length,7);
      yaml.set("Elysium",patched);
      await text("Elysium.yaml").click();
      await text("1 个订阅 · 1 个落地 · 规则分流").waitFor();
      assert.equal(await field("密码").inputValue(),"example");
      assert.equal(await page.locator(".world-yaml-editor").count(),0);
      await text("更新节点列表").click();
      await text("更新节点列表").waitFor();
      assert.equal(yaml.get("Elysium"),patched);
      const udp=page.locator(".preset-fields .os-select").filter({hasText:"UDP 转发"}).locator("button");
      assert.equal((await udp.innerText()).trim(),"关闭");
      await check("restored");
      await udp.press("Enter");
      await page.getByRole("option",{name:"开启",exact:true}).click();
      await text("保存并更新节点").click();
      await text("更新节点列表").waitFor();
      expected.proxies[0].udp=true;
      assert.deepEqual(parse(yaml.get("Elysium")),expected);
      await text("Elysium-01").click();
      await text("Elysium.yaml").click();
      await text("1 个订阅 · 1 个落地 · 规则分流").waitFor();
      assert.equal((await udp.innerText()).trim(),"开启");
      await check("udp-on");
      // The reserved entry stays a form even when its source cannot be mapped.
      await text("Elysium-01").click();
      await page.locator(".world-yaml-editor").waitFor();
      const beforeConflict = writes.length;
      yaml.set("Elysium","mode: rule\nrules: []\n");
      await text("Elysium.yaml").click();
      await text("预设尚未载入").waitFor();
      assert.equal(await page.locator(".world-yaml-editor").count(), 0);
      assert.equal(await field("订阅链接 1").isDisabled(), true);
      assert.equal(await text("保存并更新节点").count(), 0);
      yaml.set("Elysium",patched.replace(/^#.*\n/, "").replace("MATCH,全部","MATCH,DIRECT"));
      await text("重新读取").click();
      await text("1 个订阅 · 1 个落地 · 规则分流").waitFor();
      assert.equal(await field("订阅链接 1").inputValue(), "https://a.example/sub");
      assert.equal(writes.length, beforeConflict);
      await checkWorldRefresh(page, patched, check);
      assert.deepEqual(errors,[]);
      console.log(width,theme,"PASS");
    } catch (error) {
      console.log(errors, (await page.locator("body").innerText()).slice(-500));
      await check("error");
      throw error;
    } finally { await page.close(); }
  }
} finally {
  await browser?.close();
  server.httpServer.close();
}
