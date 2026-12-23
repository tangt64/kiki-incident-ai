// 사무실 배경과 역할별 캐릭터. 피드의 문자열은 이 그림에 넣지 않는다.
(()=>{
const {roles,glyphs}=window.botStudio
const repeat=(n,draw)=>Array.from({length:n},(_,i)=>draw(i)).join('')
const rect=(x,y,w,h,c,r=0,s='none',z=1)=>'<rect x="'+x+'" y="'+y+'" width="'+w+'" height="'+h+'" rx="'+r+'" fill="'+c+'" stroke="'+s+'" stroke-width="'+z+'"/>'
const path=(d,s='none',z=1,c='none',more='')=>'<path d="'+d+'" fill="'+c+'" stroke="'+s+'" stroke-width="'+z+'" '+more+'/>'
const dot=(x,y,r,c)=>'<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+c+'"/>'
const group=(t,content,cl='')=>'<g transform="'+t+'" class="'+cl+'">'+content+'</g>'
function room(retro){
  const id=retro?'koph':'kowl'
  const ink=retro?'#020e08':'#071025',edge=retro?'#448f54':'#365785',slab=retro?'#0c2a18':'#182e52',lit=retro?'#8bfc86':'#67e1ff',warm=retro?'#7fef76':'#ffba73',steel=retro?'#144525':'#2b486f',muted=retro?'#276d3a':'#234166'
  const url=k=>'url(#'+id+k+')'
  const grad=(k,colors,rad=false)=>'<'+(rad?'radialGradient':'linearGradient x2="0" y2="1"')+' id="'+id+k+'">'+colors.map((c,i)=>'<stop offset="'+i/(colors.length-1)+'" stop-color="'+c+'"/>').join('')+'</'+(rad?'radialGradient':'linearGradient')+'>'
  let art='<defs>'+grad('sky',retro?['#020e08','#092514','#18592b']:['#071840','#3149a1','#af87d5','#feaa81'])+grad('floor',retro?['#020d07','#092a13','#021009']:['#101e39','#254573','#0a142c'])+grad('halo',[lit,lit+'00'],true)+grad('coat',['#ffffff','#e2f1ff','#83a6cd'])+grad('visor',['#25496d','#071325','#0d1e34'])+grad('light',[lit+'3b',lit+'00'])+'</defs>'
  art+=rect(0,0,800,368,ink)+rect(0,20,800,194,url('sky'))
  art+=repeat(54,i=>dot(24+(i*179)%750,31+(i*i*7)%87,i%4===0?1.1:.62,retro?'#90ffa2':'#dbf6ff'))
  art+=dot(505,77,51,url('halo'))+dot(505,77,17,retro?'#95ff99':'#fff2ce')+dot(511,71,15,retro?'#0a2716':'#253c89')
  for(let l=0;l<2;l++){
    art+=repeat(28,i=>{
      let x=i*31-l*14,y=103+((i*43+(l*17))%70)+l*28
      let b=rect(x,y,33,222-y,l?ink:retro?'#0d361d':'#344583',0,l?muted:'none')
      if(i%3===0)b+=path('M'+(x+12)+' '+y+'v-20',steel,2)+dot(x+12,y-20,1.8,warm)
      return b+repeat(Math.floor((211-y)/9),j=>repeat(4,k=>(i+5*j+7*k+j*k)%9<3?rect(x+4+k*7,y+4+j*9,3.5,3,(i+j+k)%5?l?edge:retro?'#52a15a':'#888cd7':warm):''))
    })
  }
  art+=repeat(5,i=>rect(75+i*161,18,12,202,ink)+rect(84+i*161,23,2,198,edge))
  art+=rect(0,205,800,20,slab,0,edge)+rect(0,209,800,5,ink)+rect(0,224,800,144,url('floor'))
  art+=repeat(17,i=>path('M'+(i*75-200)+' 224L'+(400+((i*75-600)*2.6))+' 368',muted,1.25))+[232,246,267,298,342].map(y=>path('M0 '+y+'H800',muted,1.25)).join('')
  art+=path('M0 0H800V43L660 23H140L0 43Z',edge,2,slab)+path('M0 0H800L698 19H100Z','none',0,ink)
  art+=repeat(3,i=>group('translate('+(109+236*i)+' 13)',rect(-6,-5,122,14,steel,4)+rect(0,-1,110,5,lit,2)+path('M0 5H110L168 148H-58Z','none',0,url('light'))))
  art+=path('M0 191H800M0 196H800',ink,3)+path('M0 190H800',edge,1)
  art+=rect(0,42,23,160,slab,2,edge)+rect(8,53,3,129,lit)
  const monitor=(x,y,w,h,kind)=>{
    let output=rect(-4,-4,w+8,h+10,ink,5,edge,2)+rect(1,1,w-2,h-2,retro?'#021009':'#0c2350',3,muted)+rect(5,5,8,3,lit)+rect(16,5,18,3,edge)+dot(w-7,7,1.8,warm)+rect(w/2-7,h+6,14,10,steel)
    if(kind===0){
      output+=repeat(5,i=>path('M6 '+(16+i*9)+'H'+(w-6),muted))
      output+=path('M6 42L14 37L21 40L27 27L33 34L40 32L46 16L54 31L60 29L66 38L73 24L81 21L88 26',lit,2.3)
      output+=rect(6,h-8,w-12,3,steel)+rect(6,h-8,28,3,warm)
    } else if(kind===1)output+=repeat(8,i=>rect(7+8*(i%3),14+6*i,12+(i*13)%43,2.7,i%4===0?warm:i%3===0?lit:edge))
    else output+=repeat(15,i=>rect(6+i*7,h-7-(i*19%26),4,4+(i*19%26),i%5?lit:warm))
    return group('translate('+x+' '+y+') skewY('+(x<106?7:-5)+')',output)
  }
  art+=monitor(30,65,108,46,2)+monitor(8,124,97,65,0)+monitor(117,132,96,65,1)
  art+=path('M0 221L226 213V263L0 301Z',edge,2,slab)+path('M0 207L218 201L248 221L0 251Z',edge,2,steel)+path('M0 252L247 222V231L0 263Z','none',0,ink)+path('M0 254L245 225',lit,2)
  art+=group('translate(59 221) skewX(23) rotate(-6)',rect(0,0,83,15,ink,2,edge)+repeat(3,j=>repeat(12,i=>rect(4+i*6.4,2+j*4,5,2,j===1?lit:edge))))
  art+=rect(25,202,17,22,warm,3)+rect(24,201,19,4,ink,1,edge)+path('M43 206q13 3 0 11',warm,3)
  art+=repeat(4,i=>path('M'+(15+33*i)+' 265v22',ink,6))
  const rack=(x,y,s)=>{
    let shell=path('M0 0L25 -12H112L90 0ZM90 0L112 -12V203L90 218Z',edge,1,steel)+rect(0,0,90,218,ink,3,edge,2)+rect(5,4,80,208,slab,0,muted)+rect(11,9,68,4,lit,1)
    shell+=repeat(11,i=>group('translate(10 '+(19+i*17)+')',rect(0,0,70,14,ink,1,edge)+repeat(8,j=>rect(5+j*5,4,2.6,6,steel)) +dot(52,7,2,i%3?lit:warm)+group('',dot(61,7,2,i%2?warm:lit),'ko-led')))
    return group('translate('+x+' '+y+') scale('+s+')',shell)
  }
  art+=rack(598,59,.86)+rack(683,45,1.05)+rack(789,38,1.16)
  art+=path('M621 251L737 287H800M10 324L137 293',edge,3)+path('M643 263L754 300H800M0 334L132 302',lit,2)
  art+=repeat(2,i=>group('translate('+(i?800:0)+' 0) scale('+(i?-1:1)+' 1)',path('M0 290L113 330L158 368H0Z',edge,2,slab)+path('M0 298L110 336L140 368H0Z',ink,7,retro?'#03150b':'#0b1a39')+repeat(5,j=>path('M0 '+(315+9*j)+'l'+(j%2?54:79)+' '+(j%2?17:25),j===1?lit:steel,3))))
  art+=path('M606 82H666',lit,4,'none','class="ko-scan"')
  art+=path('M19 182h66',lit,3,'none','class="ko-trace" stroke-dasharray="12 6"')
  return art
}
function bot(role,style,retro){
  const c='currentColor',dark=retro?'#03160c':'#07112b',coat='url(#kowlcoat)'
  const glyph=glyphs[roles.indexOf(role)]
  const mark=path(glyph,c,2.7,'none','stroke-linejoin="round" stroke-linecap="round"')
  if(style===2&&!retro)return group('translate(0 -55)',dot(0,0,43,dark)+path('M0 -46A46 46 0 1 0 .1 -46',c,6,'none','stroke-dasharray="35 10"')+group('scale(2.5)',mark,'ko-hands'))
  const helmet=role==='executor',security=role==='daybreak',headset=role==='investigator'
  const pixel=retro||style===1
  let body='',head='',tool=''
  if(pixel){
    const pixels=rows=>rows.map((s,j)=>Array.from(s,(v,k)=>v==='.'?'':rect(k*5-50,5*j-111,5.06,5.06,({X:c,o:retro?'#3e994d':'#3371a7',b:dark,w:retro?'#d3ffbe':'#fff'})[v])).join('')).join('')
    head=pixels([
      helmet?'........XXXX........':'.........XX.........',
      helmet?'......XXoXXoXX......':'.........oX.........',
      '.....XXXXXXXXXX.....',
      '...XXwwwwwwwwwwXX...',
      helmet?'..XXooXXooooXXooXX..':'..XXooooooooooooXX..',
      helmet?'.XXXXXXXXXXXXXXXXXX.':'..XoXXXXXXXXXXXXoX..',
      '.XXoXbbbbbbbbbbXoXX.',
      '.XooXbbbbbbbbbbXooX.',
      '.XooXbbbbbbbbbbXooX.',
      '.XooXbbbbbbbbbbXooX.',
      '.XXoXbbbbbbbbbbXoXX.',
      '..XXoXbbbbbbbbXoXX..',
      '...XXoXXXXXXXXooX...',
      '.....XXXXXXXXXX.....'
    ])+group('',rect(-15,-75,10,12,c)+rect(5,-75,10,12,c),'ko-eyes')
    body=pixels(Array(14).fill('').concat(['.......oooooo.......','.....XXXXXXXXXX.....','....XXoXbbbbXoXX....','...XoXoXbXXbXoXoX...','...XX.oXbbbbXo.XX...','......XXXXXXXX......','......XX....XX......','.....XXX....XXX.....']))
    if(headset)head+=path('M-39 -58v9h19',c,5)+rect(-24,-53,9,6,c)
    if(security)head+=path('M-9 -99L0 -102L9 -99V-91L0 -84L-9 -91Z',c,3,dark)
  }else{
    body=rect(-20,-20,14,17,dark,6)+rect(6,-20,14,17,dark,6)+rect(-26,-12,22,12,coat,6,dark,2)+rect(4,-12,22,12,coat,6,dark,2)
    body+=rect(-29,-47,58,27,c,11,dark,3)+rect(-23,-50,46,39,coat,13,dark,3)+rect(-16,-40,32,19,'#172d50',7)+rect(-9,-34,18,6,c,3)
    body+=group('rotate(18 -26 -37)',rect(-37,-44,15,29,coat,7,dark,2)+rect(-37,-25,15,12,c,6,dark,2))
    head=path('M0 -89V-106',dark,5)+dot(0,-107,6,c)+dot(-1,-109,2,'#fff')
    head+=rect(-45,-79,90,28,c,10,dark,3)+rect(-39,-95,78,57,coat,22,dark,3)+rect(-33,-86,66,42,'url(#kowlvisor)',17,dark,2)
    head+=path('M-26 -75Q-24 -82 -10 -82H17', '#50708f',2)
    head+=group('',[-12,13].map(x=>rect(x-3,-73,7,15,c,3.5)+rect(x-2,-72,3,7,'#f6feff',1.5)).join(''),'ko-eyes')
    head+=path('M-4 -57Q0 -53 5 -57',c,2.5)
    head+=dot(-22,-58,2.5,'#d28c9f')+dot(23,-58,2.5,'#d28c9f')
    if(headset)head+=path('M-42 -62Q-43 -44 -23 -47',dark,4)+rect(-28,-51,13,8,c,4,dark,2)+path('M-40 -78C-35 -104 33 -104 40 -78',c,5)
    if(security)head+=path('M-12 -97L0 -102L12 -97V-89Q12 -81 0 -76Q-12 -81 -12 -89Z',dark,3,c)+path('M-5 -90L-1 -86L6 -94',dark,3)
    if(helmet)head+=path('M-38 -83Q-34 -108 0 -108Q34 -108 38 -83Z',dark,3,c)+rect(-43,-89,86,10,c,5,dark,2)+rect(-6,-111,12,23,c,3,dark,2)+path('M-25 -95Q-21 -102 -14 -102','#ffe2be',3)
  }
  tool+=rect(21,-41,25,14,pixel?dark:coat,7,pixel?c:dark,3)
  if(helmet)tool+=path('M35 -25L42 -55Q36 -63 45 -70L46 -62L52 -60L57 -67Q61 -56 50 -53L43 -25Z',retro?c:dark,2.7,retro?dark:'#b9d3ea')
  else tool+=group('translate(40 -47) rotate(10)',rect(-15,-17,30,34,dark,pixel?0:5,c,2)+mark)
  tool+=rect(30,-36,16,13,c,pixel?0:7,dark,2)
  return group('',body+head+group('',tool,'ko-hands'),'ko-head')
}
window.botStudio.art={room,bot}
})()
