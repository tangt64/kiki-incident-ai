const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
class Element {
 constructor(tag){this.tagName=tag;this.children=[];this.dataset={};this.className='';this.textContent='';this.open=false;}
 append(...nodes){for(const node of nodes){if(node.parent)node.parent.children.splice(node.parent.children.indexOf(node),1);node.parent=this;this.children.push(node);}}
 querySelector(selector){return this.children.find(node=>selector==='h3'?node.tagName==='h3':node.className==='meta');}
}
const source=fs.readFileSync(path.join(__dirname,'../web/ux.js'),'utf8').split('\n(()=>{')[0];
function setup(item){const context={document:{createElement:tag=>new Element(tag)},incidentSeverity:()=>['주의','warning']};vm.createContext(context);vm.runInContext(source,context);const card=new Element('article'),title=new Element('h3'),meta=new Element('p'),button=new Element('button');meta.className='meta';let clicks=0;button.onclick=()=>clicks++;card.append(title,meta,button);context.compactIncident(card,item);return {card,title,meta,button,clicks:()=>clicks};}
test('collapsed incident keeps actions and handlers attached to the detailed row',()=>{const {card,title,meta,button,clicks}=setup({status:'analyzed',response_decision:{need:'required'}});assert.equal(card.children[0],title);assert.equal(card.children[1],meta);const detail=card.children.at(-1);assert.equal(detail.tagName,'details');assert.equal(detail.open,false);assert.equal(detail.children[0].tagName,'summary');assert.equal(button.parent,detail.children[1]);button.onclick();assert.equal(clicks(),1);assert.match(card.children[2].textContent,/생성 작업에서 실행/);});
test('normal verification and resolved incidents present different next actions',()=>{const normal=setup({status:'analyzed',response_decision:{need:'unnecessary'}}).card;assert.match(normal.children[2].textContent,/정상 확인 근거 검토/);const resolved=setup({status:'resolved'}).card;assert.match(resolved.children[2].textContent,/해결 기록 확인/);});
