// Render into a detached region, then reconcile only changed rows. Unchanged
// rows retain their DOM identity, loaded details, focus and event listeners.
const partialStamps=new WeakMap();
function partialRegion(id){const stage=document.createElement('div');stage.partialTarget=typeof id==='string'?document.getElementById(id):id;return stage}
function partialKey(node,index){return node.id||node.dataset?.key||node.dataset?.host||`${node.nodeName}:${index}`}
function preserveRowState(old,row){
 const controls=node=>[...node.querySelectorAll('input,textarea,select:not([data-task-history])')];
 const previous=controls(old),next=controls(row);const focused=document.activeElement;
 previous.forEach((input,index)=>{const replacement=next[index];if(!replacement||replacement.tagName!==input.tagName||replacement.type!==input.type||replacement.readOnly||input.type==='file')return;
  if(input.tagName==='SELECT'){if([...replacement.options].some(o=>o.value===input.value))replacement.value=input.value}else replacement.value=input.value;
  if(input.type==='checkbox'||input.type==='radio')replacement.checked=input.checked;
  if(input===focused)row.partialFocus={node:replacement,start:input.selectionStart,end:input.selectionEnd};
 });
 const details=[...row.querySelectorAll('details')];[...old.querySelectorAll('details')].forEach((d,i)=>{if(details[i])details[i].open=d.open});
}
function commitPartial(stage){
 const target=stage.partialTarget;if(!target)return;
 const old=new Map([...target.children].map((node,index)=>[partialKey(node,index),node]));
 const desired=[...stage.children];
 if(!desired.length){if(target.textContent!==stage.textContent)target.textContent=stage.textContent;return}
 // Remove only obsolete rows. Never clear the entire live container.
 const keys=new Set(desired.map(partialKey));for(const [key,node] of old)if(!keys.has(key))node.remove();
 // Empty-state text nodes cannot coexist with actual rows.
 for(const node of [...target.childNodes])if(node.nodeType===3)node.remove();
 desired.forEach((fresh,index)=>{const key=partialKey(fresh,index),previous=old.get(key),stamp=fresh.dataset?.renderKey||fresh.outerHTML;let row=fresh;
  if(previous&&partialStamps.get(previous)===stamp)row=previous;
  else {if(previous){preserveRowState(previous,fresh);previous.replaceWith(fresh)}partialStamps.set(fresh,stamp)}
  const current=target.children[index];if(current!==row)target.insertBefore(row,current||null);
  if(row.partialFocus){const f=row.partialFocus;f.node.focus({preventScroll:true});if(f.start!=null&&typeof f.node.setSelectionRange==='function')f.node.setSelectionRange(f.start,f.end);delete row.partialFocus}
 });
}
const renderVersions=new Map();
function changedRender(key,data){const value=JSON.stringify(data);if(renderVersions.get(key)===value)return false;renderVersions.set(key,value);return true}
