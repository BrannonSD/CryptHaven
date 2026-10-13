// Run against synthetic fixtures only; never supply a real vault password.
const {chromium, webkit} = require('C:/Users/brann/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const token = fs.readFileSync(0, 'utf8').trim();
const base = 'http://127.0.0.1:8766';
const password = 'Synthetic-test-🔐-café';
const dir = 'O:/CryptHaven-remote-runtime/ux-evidence';
fs.mkdirSync(dir, {recursive:true});
const results = [];
async function run(engine, name, options = {}) {
  const browser = await engine.launch({headless:true, ...options});
  try {
    const context = await browser.newContext({viewport:{width:390,height:844},hasTouch:true});
    const page = await context.newPage();
    const errors = [], requests = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => requests.push({url:request.url(),method:request.method(),body:request.postData()}));
    await page.goto(base + '/selftest');
    await page.getByRole('button',{name:'Run tests'}).click();
    await page.getByText('ALL CRYPTO TESTS PASSED',{exact:false}).waitFor({timeout:30000});
    results.push(name+': synthetic cross-language crypto PASS');
    await page.goto(base+'/#access='+token);
    await page.screenshot({path:dir+'/'+name+'-unlock.png'});
    await page.getByRole('button',{name:'Show password',exact:true}).click();
    assert.equal(await page.locator('#password').getAttribute('type'),'text');
    await page.getByRole('button',{name:'Hide password',exact:true}).click();
    await page.getByLabel('Vault password',{exact:true}).fill('Incorrect synthetic password');
    await page.getByRole('button',{name:'Unlock vault',exact:false}).click();
    await page.getByText('Couldn’t unlock.',{exact:false}).waitFor();
    assert.equal(await page.locator('#password').inputValue(),'');
    async function unlock() {
      await page.getByLabel('Vault password',{exact:true}).fill(password);
      await page.getByRole('button',{name:'Unlock vault',exact:false}).click();
      await page.locator('#gallery').waitFor({state:'visible',timeout:30000});
    }
    await unlock();
    await page.waitForFunction(() => [...document.querySelectorAll('#grid img')].filter(i=>i.complete&&i.naturalWidth>0).length >= 6);
    assert.equal(await page.locator('.tile').count(),25);
    const fit = () => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
    assert(await fit(),'phone horizontal overflow');
    await page.screenshot({path:dir+'/'+name+'-gallery.png'});
    await page.getByRole('button',{name:'Photos',exact:true}).click();
    assert.equal(await page.locator('.tile').count(),24);
    await page.getByRole('button',{name:'Starred',exact:true}).click();
    assert.equal(await page.locator('.tile').count(),6);
    await page.getByRole('button',{name:'All',exact:true}).click();
    await page.getByLabel('Folder',{exact:true}).selectOption('Trips/A very long folder name for phone layouts');
    assert.equal(await page.locator('.tile').count(),6); assert(await fit(),'long folder overflow');
    await page.getByLabel('Folder',{exact:true}).selectOption('*');
    await page.getByLabel('Search collection').fill('not-present');
    await page.getByRole('heading',{name:'No matching media'}).waitFor();
    await page.getByRole('button',{name:'Show all media',exact:true}).click();
    assert.equal(await page.locator('.tile').count(),25);
    await page.getByRole('button',{name:'Show filenames',exact:true}).click();
    assert(await page.locator('#grid').evaluate(e=>e.classList.contains('show-names')));
    await page.getByRole('button',{name:'Hide filenames',exact:true}).click();
    await page.getByLabel('Sort media').selectOption('name');
    assert((await page.locator('.tile').first().getAttribute('aria-label')).includes('Alpine'));
    await page.locator('.tile').first().click();
    await page.waitForFunction(() => {const i=document.querySelector('#media img');return i?.complete&&i.naturalWidth>0;});
    assert(await page.getByRole('button',{name:'Previous media',exact:true}).isDisabled());
    await page.screenshot({path:dir+'/'+name+'-viewer.png'});
    await page.getByRole('button',{name:'Zoom',exact:true}).click();
    assert(await page.locator('#stage').evaluate(e=>e.classList.contains('zoomed')));
    await page.getByRole('button',{name:'Zoom',exact:true}).click();
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(() => document.querySelector('#viewer-count').textContent==='2 / 25');
    await page.evaluate(() => {
      const stage=document.querySelector('#stage');
      const start=new Event('touchstart',{bubbles:true});
      Object.defineProperty(start,'touches',{value:[{clientX:280,clientY:300}]}); stage.dispatchEvent(start);
      const end=new Event('touchend',{bubbles:true});
      Object.defineProperty(end,'changedTouches',{value:[{clientX:80,clientY:305}]}); stage.dispatchEvent(end);
    });
    await page.waitForFunction(() => document.querySelector('#viewer-count').textContent==='3 / 25');
    await page.setViewportSize({width:844,height:390});
    const layout = await page.evaluate(() => {
      const footer=document.querySelector('.viewer-footer').getBoundingClientRect();
      const stage=document.querySelector('#stage').getBoundingClientRect();
      return {footerBottom:footer.bottom,height:innerHeight,stageHeight:stage.height,overflow:document.documentElement.scrollWidth>innerWidth};
    });
    assert(layout.footerBottom<=layout.height+1&&layout.stageHeight>100&&!layout.overflow,'landscape viewer clipping');
    await page.screenshot({path:dir+'/'+name+'-landscape.png'});
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#viewer').getAttribute('open'),null);
    for(const viewport of [{width:320,height:740},{width:1440,height:900}]){
      await page.setViewportSize(viewport); assert(await fit(),'responsive overflow '+viewport.width);
    }
    await page.setViewportSize({width:390,height:844});
    await page.getByRole('button',{name:'Videos',exact:true}).click();
    assert.equal(await page.locator('.tile').count(),1);
    await page.getByRole('button',{name:'Open Synthetic.mp4',exact:true}).click();
    if(name==='chromium') {
      await page.waitForFunction(() => {const v=document.querySelector('video');return v?.readyState>=2&&v.videoWidth>0;});
      await page.locator('video').evaluate(v=>v.play());
      await page.waitForFunction(() => document.querySelector('video').ended);
      results.push(name+': whole-file video decrypt/playback PASS');
    }
    await page.getByRole('button',{name:'Close viewer',exact:true}).click();
    await page.getByRole('button',{name:'All',exact:true}).click();
    // Network failure must have a retry and closing it must return to the same grid.
    await page.route('**/api/blob/enc_ui_0.enc',route=>route.abort());
    await page.getByRole('button',{name:'Open Alpine morning 01.jpg',exact:true}).click();
    await page.getByRole('button',{name:'Try again',exact:true}).waitFor({state:'visible'});
    await page.unroute('**/api/blob/enc_ui_0.enc');
    await page.getByRole('button',{name:'Try again',exact:true}).click();
    await page.waitForFunction(() => {const i=document.querySelector('#media img');return i?.complete&&i.naturalWidth>0;});
    await page.getByRole('button',{name:'Close viewer',exact:true}).click();
    await page.setViewportSize({width:390,height:500});
    await page.evaluate(()=>window.scrollTo(0,document.body.scrollHeight));
    await page.waitForFunction(()=>document.querySelector('.tile').dataset.visible==='false');
    assert.equal(await page.locator('.tile').first().locator('img').count(),0,'offscreen thumbnail retained');
    await page.evaluate(()=>window.scrollTo(0,0));
    await page.waitForFunction(()=>{const i=document.querySelector('.tile img');return i?.complete&&i.naturalWidth>0;});
    await page.setViewportSize({width:390,height:844});
    results.push(name+': offscreen thumbnail cleanup and reload PASS');
    await page.getByRole('button',{name:'Lock vault',exact:true}).click();
    assert.equal(await page.locator('.tile').count(),0);
    assert.equal(await page.locator('#caption').getAttribute('title'),'');
    assert.equal(await page.locator('#media img,#media video').count(),0);
    assert.equal(await page.locator('#folders option').count(),0);
    await page.reload();
    assert(page.url().includes('#access='),'refresh loses access fragment');
    await unlock();
    const storage=await page.evaluate(()=>({local:localStorage.length,session:sessionStorage.length,cookies:document.cookie}));
    assert.deepEqual(storage,{local:0,session:0,cookies:''});
    assert(!requests.some(r=>r.method!=='GET'||r.body||r.url.includes(password)),'password or mutation request');
    assert.equal(errors.length,0,errors.join('\n'));
    results.push(name+': phone/320px/desktop/landscape, folder/search/sort/filters, zoom/swipe/keyboard, retry, lock, refresh, no browser storage/password request PASS');
    await context.close();
  } finally {await browser.close();}
}
(async()=>{
  await run(chromium,'chromium');
  await run(webkit,'webkit',{executablePath:'C:/Users/brann/AppData/Local/ms-playwright/webkit-2359/Playwright.exe'});
  fs.writeFileSync(dir+'/results.json',JSON.stringify(results,null,2));
  console.log(results.join('\n'));
})().catch(error=>{console.error(error);process.exitCode=1;});
