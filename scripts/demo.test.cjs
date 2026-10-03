const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('exhibition replay advances, pauses, and stops outside demo view', () => {
  const elements = new Map();
  const listeners = new Map();
  let nextTimer = null;
  function element(id = '') {
    return {
      id, open: id === 'demo-legacy', value: id === 'demo-speed' ? '4500' : '', textContent: '', style: {}, children: [],
      className: '', attributes: {}, dataset: {},
      setAttribute(name, value) { this.attributes[name] = value; },
      addEventListener(name, fn) { listeners.set(`${id}:${name}`, fn); },
      replaceChildren(...children) { this.children = children; },
      append(...children) { this.children.push(...children); },
      querySelector() { return elements.get('progress'); },
      get childElementCount() { return this.children.length; },
    };
  }
  const document = {
    hidden: false,
    fullscreenElement: null,
    getElementById(id) { if (!elements.has(id)) elements.set(id, element(id)); return elements.get(id); },
    createElement: () => element(),
    addEventListener(name, fn) { listeners.set(`document:${name}`, fn); },
  };
  elements.set('progress', element('progress'));
  const location = { hash: '#demo' };
  const window = { addEventListener(name, fn) { listeners.set(`window:${name}`, fn); } };
  const source = fs.readFileSync(path.join(__dirname, '..', 'web', 'demo.js'), 'utf8');
  vm.runInNewContext(source, {
    document, location, window,
    // This test isolates replay behavior from the shared DOM reconciler.
    partialRegion(id) { const stage=element();stage.target=document.getElementById(id);return stage; },
    commitPartial(stage) { stage.target.replaceChildren(...stage.children); },
    setTimeout(fn) { nextTimer = fn; return 1; },
    clearTimeout() { nextTimer = null; },
  });
  assert.equal(elements.get('demo-scenario-name').textContent, '서비스 장애');
  assert.equal(elements.get('demo-stage-number').textContent, '01 / 07');
  assert.equal(elements.get('demo-incident-status').textContent, '수집 중');
  assert.equal(elements.get('demo-incident-timeline').children.length, 1);
  assert.equal(typeof nextTimer, 'function');
  for (let i = 0; i < 6; i++) nextTimer();
  assert.equal(elements.get('demo-incident-status').textContent, '검증 완료');
  assert.equal(elements.get('demo-incident-timeline').children.length, 7);
  nextTimer();
  assert.equal(elements.get('demo-scenario-name').textContent, '자원 경고');
  assert.equal(elements.get('demo-incident-status').textContent, '수집 중');
  listeners.get('demo-play:click')();
  assert.equal(nextTimer, null);
  assert.equal(elements.get('demo-loop-label').textContent, '일시정지');
  listeners.get('demo-play:click')();
  assert.equal(typeof nextTimer, 'function');
  listeners.get('demo-next:click')();
  listeners.get('demo-reset:click')();
  assert.equal(elements.get('demo-stage-number').textContent, '01 / 07');
  assert.equal(elements.get('demo-scenario-name').textContent, '서비스 장애');
  assert.equal(typeof nextTimer, 'function');
  location.hash = '#incidents';
  listeners.get('window:hashchange')();
  assert.equal(nextTimer, null);
});
