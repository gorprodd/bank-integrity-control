// Снимки web-интерфейса на этапах масштабного испытания (реальный сервер, без подмены данных)
const path = require('path'), os = require('os');
const pw = require(path.join(os.homedir(), '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright'));
const [BASE, OUT, phase] = process.argv.slice(2);
const token = Buffer.from('admin:local-admin-2026').toString('base64');
(async () => {
  const b = await pw.chromium.launch({ headless: true, executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
  const vp = { viewport: { width: 1600, height: 1000 }, locale: 'ru-RU', timezoneId: 'Europe/Moscow', deviceScaleFactor: 1 };
  const saved = [];
  const shot = async (p, name) => { const f = path.join(OUT, `${phase}_${name}.png`); await p.screenshot({ path: f }); saved.push(f); };
  if (phase === 'healthy') {
    const c0 = await b.newContext(vp); const p0 = await c0.newPage(); await p0.goto(BASE); await p0.waitForTimeout(1500);
    await shot(p0, 'login'); await c0.close();
  }
  const c = await b.newContext(vp); await c.addInitScript(t => sessionStorage.setItem('integrity-auth', t), token);
  const p = await c.newPage(); p.setDefaultTimeout(300000);
  await p.goto(BASE); await p.getByRole('button', { name: 'Обновить данные', exact: true }).waitFor();
  await p.getByLabel('Автообновление каждые 5 секунд').uncheck();
  await p.waitForTimeout(1500);
  async function nav(l) { await p.getByRole('navigation').getByRole('button', { name: l, exact: true }).click(); await p.getByRole('heading', { level: 1, name: l, exact: true }).waitFor(); await p.waitForTimeout(1500); }
  async function deviations() { await nav('Объекты'); await p.getByLabel('Последний результат').selectOption('deviation'); await p.waitForTimeout(1500); }
  if (phase === 'healthy') {
    await shot(p, 'overview');
    await nav('Объекты'); await shot(p, 'objects');
    await nav('Агенты'); await shot(p, 'agents');
  } else if (phase === 'changed') {
    await shot(p, 'overview');
    await deviations(); await shot(p, 'objects_deviation');
    await p.getByRole('button', { name: 'Компонент 00000', exact: true }).click(); await p.waitForTimeout(2000); await shot(p, 'object_card');
    await nav('События'); await shot(p, 'events');
  } else if (phase === 'stopped') {
    await shot(p, 'overview');
    await nav('Объекты'); await shot(p, 'objects');
    await nav('Агенты'); await shot(p, 'agents');
    await nav('Наблюдение'); await shot(p, 'gaps');
  } else if (phase === 'restart') {
    await shot(p, 'overview');
    await deviations(); await shot(p, 'objects_deviation');
    await nav('Наблюдение'); await shot(p, 'gaps');
  } else if (phase === 'final') {
    await shot(p, 'overview');
    await nav('Доставка'); await shot(p, 'delivery');
    await nav('Отчёты'); await shot(p, 'reports');
  }
  await b.close();
  console.log(saved.join('\n'));
})().catch(e => { console.error(e); process.exit(1); });
