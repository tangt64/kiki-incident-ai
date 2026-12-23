(()=>{
// 한 장면에서 공통으로 쓰는 볼륨, 하이라이트와 외곽선
const ink='#172640', edge='#466385', paper='#fff'
const colors=[
 ['#248fd7','#78e9ff','#0064ac'],['#2069cc','#84d4ff','#114f98'],['#16b682','#89f2c8','#088766'],['#8255db','#d5bbff','#6739af'],
 ['#ff6867','#ffaba0','#e5354a'],['#ffbe29','#ffea84','#e58800'],['#3888fb','#93d4ff','#115dcd'],['#45c9c8','#90f6e7','#1797a3'],
 ['#465ce4','#94b1ff','#293cb4'],['#19a2a3','#acffde','#00877c']
]
const part=(name,content)=>'<g data-p="'+name+'">'+content+'</g>'
const path=(d,fill='none',stroke=ink,w=2.9)=>`<path d="${d}" fill="${fill}" stroke="${stroke}" stroke-width="${w}"/>`
const rect=(x,y,w,h,r,fill,stroke=ink,sw=2.8)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>`
const dot=(x,y,r,f,s=ink,w=2.8)=>`<circle cx="${x}" cy="${y}" r="${r}" fill="${f}" stroke="${s}" stroke-width="${w}"/>`
const grp=(t,content)=>'<g transform="'+t+'">'+content+'</g>'
const ellipse=(cx,cy,rx,ry,f,s='none',w=2.8)=>`<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" fill="${f}" stroke="${s}" stroke-width="${w}"/>`
const gloss=(d)=>path(d,'none','#ffffffa8',3)
function defs(){
 const gradient=(id,stops)=>'<linearGradient x1="15%" x2="65%" y2="100%" id="crew-flow-'+id+'">'+stops.map((c,i)=>'<stop offset="'+i*100/(stops.length-1)+'%" stop-color="'+c+'"/>').join('')+'</linearGradient>'
 return '<svg style="position:absolute;width:0;height:0" aria-hidden="true"><defs>'+
 gradient('ceramic',['#f4f8ff','#fff','#fff','#e3ebfc'])+gradient('glass',['#334156','#29364d','#17233c'])+gradient('steel',['#eef5ff','#c7d2e4','#9eaec7'])+gradient('rack',['#bfcee2','#7e94b1'])+
 colors.map(([a,b,c],i)=>gradient('c'+i,[b,a,a,c])).join('')+'</defs></svg>'
}
const ceramic='url(#crew-flow-ceramic)',glass='url(#crew-flow-glass)',steel='url(#crew-flow-steel)'
function helmet(i){
 const [main,shine,shadow]=colors[i],tone='url(#crew-flow-c'+i+')'
 const hood=i===4
 const antenna=path('M71 35L66 19')+dot(65,15,8,tone)+ellipse(63,12,2.8,2,'#ffffffc9')
 const outer=hood?path('M79 27C49 26 27 59 17 85C9 107 37 124 69 125C114 128 145 109 141 81C137 53 112 26 79 27Z',tone)+gloss('M34 63Q47 40 62 36'): ''
 const shell=path('M'+(hood?'47 88C47 64 67 46 95 45C121 44 139 61 138 87C137 112 111 119 86 119C62 119 47 109 47 88Z':
  '25 81C25 53 47 35 77 33C110 30 136 50 136 81C136 107 113 119 82 119C51 119 25 106 25 81Z'),ceramic)
 const top=i===4?'':path('M26 79C22 56 47 27 80 27Q121 26 134 65Q104 40 66 51Q44 56 35 82Z',tone)+gloss('M37 62Q45 43 68 37')
 const strip= i===6?
    path('M20 77C21 46 48 26 78 26Q122 27 133 58Q118 51 80 66Q51 75 43 68L31 82Z',tone)+path('M44 68Q71 68 93 55Q126 40 144 61Q150 75 138 73Q120 55 93 64Q56 79 44 68','#196ad6')+path('M89 37L85 41L88 45L93 41Q95 49 88 49L82 55L79 52L85 46Q82 39 89 37Z',paper,'none')+gloss('M43 46Q51 38 65 34'):
    i===5?path('M23 84C20 47 50 27 81 28Q124 29 134 73L129 83C127 53 107 36 81 36Q37 37 30 81Z',tone):top
 const ears=hood?'':ellipse(30,84,16,19,tone,ink)+ellipse(29,84,11.2,15,i===6?ceramic:main,shadow,1.5)+gloss('M21 83Q21 76 26 73')
 const visor=path('M58 84C58 66 72 59 95 58C118 56 129 64 129 82C129 100 112 106 92 106Q58 107 58 84Z',glass,'#24304b',1.6)
 const eyes=part('eyes',rect(76,75,9,15,5,'#b8f8ff','none')+rect(107,74,9,15,5,'#b8f8ff','none')+dot(79,78,2.5,paper,'none')+dot(110,77,2.5,paper,'none'))
 const happy=part('happy',path('M74 85Q80 69 87 85M104 84Q110 68 117 84','none','#bdfaff',5)+path('M75 82Q80 72 85 81M105 81Q110 71 115 80','none',paper,2))
 const wink=part('mouth',ellipse(96,93,3.5,1.8,'#c2fbff'))
 const glasses=i===2?rect(67,70,26,23,9,'#66e1cd22','#98ebcc',2.3)+rect(99,70,25,23,9,'#66e1cd22','#98ebcc',2.3)+path('M93 79Q96 76 99 79','none','#96eac9',2):''
 const mic=i===0||i===1?path('M34 97Q37 114 65 110')+rect(61,105,15,8,4,ink):''
 const emblem=i===3?path('M80 30L83 37L90 39L83 41L80 48L77 41L70 39L77 37Z',paper,'none'):
  i===8?path('M66 37L79 43L92 37M69 32L79 36L89 32','none',paper,3):
  i===9?path('M73 30H87V46L80 42L73 46Z',paper,'none'):''
 return antenna+outer+shell+strip+ears+visor+eyes+happy+wink+glasses+mic+emblem
}
function workstation(i){
 const [a,b,z]=colors[i],coat='url(#crew-flow-c'+i+')',check=path('M157 135l5 4 10 -11','none','#fff',3.7)
 const laptop=path('M90 151L106 119Q107 116 111 116L161 116Q168 116 165 122L154 151Q153 155 148 155H95Q88 155 90 151Z',steel)+ellipse(129,135,4.8,5,paper)
 const stand=path('M164 135L162 145H183L181 135',steel)+rect(149,144,49,7,3,steel)
 const monitor=rect(134,58,84,78,6,steel)+rect(140,64,72,65,4,'#4089ff',edge,1.5)
 const shield=path('M176 74Q184 80 193 81V95Q193 109 176 116Q159 108 159 95V81Q168 80 176 74Z','#fff','none')+path('M169 94L174 99L184 88','none','#417fff',4)
 const day=stand+monitor+shield+part('scan',rect(140,66,72,6,3,'#60fff8aa','none')+path('M141 68H211','none',paper,2))
 const graph=stand+monitor+rect(140,64,72,65,4,'#203559',edge,1.5)+path('M142 85H209M142 105H209M163 66V126M189 66V126','none','#43587e',1)+path('M143 104L153 98L163 108L175 77L186 99L198 91L208 97','none','#67ecee',3)+part('pulse',dot(175,77,6,'#fff','#4fece1',3))
 const clock=part('clock',dot(178,63,19,'#fff','#b35d06',4)+dot(178,63,15,'#fff','#ffcc62',2)+path('M178 53V63H185','none','#a54f02',3))
 const board=path('M100 149L116 103Q117 98 122 98H166Q172 98 170 104L155 150Q154 155 150 155H104Q98 155 100 149Z','#ffdf8b')+path('M130 104L132 96H137Q138 87 144 92L146 96H151L149 104Z',steel)+part('write',path('M125 116H151M122 124H143M119 132H135','none','#bd8838',2))
 const racks=[0,1,2].map((j)=>grp('translate(0 '+j*28+')',rect(134,72,80,27,8,'url(#crew-flow-rack)')+rect(143,82,37,4,2,'#394e68','none')+part('led'+j,dot(199,85,4,'#fff','#3c8dfe',3)))).join('')
 const wrench=part('wrench',path('M91 137L116 114Q112 101 127 98L122 108L129 114L139 106Q142 122 125 123L102 147Z',ceramic)+ellipse(99,138,10,9,ceramic,ink))
 const list=rect(112,85,98,69,7,ceramic)+[0,1].map(j=>grp('translate(0 '+j*27+')',rect(125,96,18,18,4,a,'none')+path('M151 101H191M151 109H172','none','#96a4ba',3.5)+part('tick'+j,path('M130 104l5 5 10 -12','none',paper,3.7)))).join('')
 const logs=rect(125,81,83,73,7,'#263b64')+dot(133,89,2,'#fc909c','none')+dot(140,89,2,'#fbcc67','none')+dot(147,89,2,'#71e6de','none')+part('log',path('M136 100H178M136 109H197M136 118H158M168 118H182M136 127H186M136 136H171','none','#91e7ff',3))
 const lens=part('glass',path('M153 130L125 148','none',ink,11)+path('M152 130L125 148','none',a,6)+dot(167,119,20,'#a3deffb8',ink,3)+path('M155 118Q156 110 165 108','none',paper,3))
 const books=[0,1,2].map(j=>grp('translate('+(j===1?-6:0)+' '+(-j*14)+')',rect(140,142,69,13,5,j===1?'#83cbff':'#7ee6bd')+path('M149 149H205','none',paper,4))).join('')
 const book=path('M121 128Q151 124 166 134Q183 121 212 123L219 139Q185 137 166 143Q143 136 116 142Z',ceramic)+part('page',path('M166 140Q163 122 194 107L206 128Q188 128 166 140Z','#f4fff9')+path('M178 125L191 117M178 131L199 123','none','#69bfa4',2))
 const bulbs=part('light',path('M166 83Q166 77 159 70A19 19 0 1 1 187 70Q181 75 181 83Z','#ffe074','#b57c1b')+rect(165,83,17,7,3,steel)+path('M170 93H178M173 80V68L168 64M173 68L179 64','none','#9c721c',2.6))
 const chart=rect(117,102,92,53,7,ceramic)+[0,1,2,3].map((j)=>part('bar'+j,rect(129+j*17,132-j*6,11,14+j*6,3,j===3?z:a,'none'))).join('')
 const marks=part('marks',path(i===4?'M13 57l-7 -4M22 48l-9 -11M35 41l-3 -10':i===7?'M178 73V62M188 76L195 67':i===3?'M143 44L136 39M172 29V19M199 39L206 31':'M192 36l4 -8M201 44l9 -4','none',i===7?'#12b6b8':'#ffb427',5))
 // 지휘는 작업 경로를 추적하고, 지식 담당은 검증된 기록을 보관한다.
 const dispatch=stand+monitor+rect(140,64,72,65,4,'#203559',edge,1.5)+
  path('M151 111L176 78L201 111Z','none','#92b5ff',2)+
  dot(151,111,5,'#91fbdb','none')+dot(176,78,5,paper,'none')+dot(201,111,5,'#9ddafe','none')+
  part('transfer',dot(151,111,9,'#ffffff42',paper,2))
 const file=part('file',rect(128,77,68,62,6,ceramic)+path('M140 90H178M140 100H161','none',edge,3)+path('M170 104L177 110L187 99','none',z,4))
 const archive=file+path('M113 113H210L202 154H120Z',coat)+rect(146,124,31,7,3,paper,ink,2)
 return [[graph,laptop],['',logs+lens],['',books+book],[bulbs,chart+marks],[day,laptop+marks],[clock,board+marks],['',racks+wrench],['',list+marks],[dispatch,laptop],['',archive]][i]
}
function mascot(i,small=false){
 const tone='url(#crew-flow-c'+i+')'
 const lower=path('M47 110Q36 121 38 140Q40 154 53 154H108Q119 148 115 127L108 107Z',i===5?ceramic:tone)+path('M53 118Q61 127 86 127L104 121L101 152H63Z',i===6?'#205bbf':i===5?'#e1ebff':'#ffffff70','none')
 const hand=part('hand',path('M65 153Q56 145 60 137Q64 129 78 130Q94 132 94 144Q93 155 79 155Z',ceramic))
 const arm=part('hand',grp('rotate(-13 95 135)',ellipse(99,134,13,12,ceramic,ink)))
 const overalls=i===6?path('M49 117L60 121L66 154H58ZM91 122L100 118L98 152H89Z','#2475e0')+rect(67,137,18,4,2,paper,'none'):''
 const head=part('head',helmet(i))
 const [rear,front]=small?['','']:workstation(i)
 const group=small?head:ellipse(113,155,105,9,'#e0e7f2')+rear+part('body',lower+overalls+head+(i===5||i===7?arm:hand))+front
 return '<svg aria-hidden="true" class="'+(small?'cf-face':'cf-robot')+'" viewBox="'+(small?'9 1 140 128':'0 0 226 168')+'" stroke-linejoin="round" stroke-linecap="round">'+group+'</svg>'
}

function partsOf(node){return Object.fromEntries([...node.querySelectorAll('[data-p]')].map(el=>[el.dataset.p,el]))}
function motion(parts,i,active,complete,now,reduced,waiting){
 const P=(id,tr)=>parts[id]?.setAttribute('transform',tr)
 const show=(id,amount)=>parts[id]?.setAttribute('opacity',amount)
 const turn=(a,x,y)=>'rotate('+a+' '+x+' '+y+')'
 const move=(x,y)=>'translate('+x+' '+y+')'
 const wave=(n)=>Math.sin(now*n),cycle=(n)=>now%n/n
 const live=active&&!reduced
 const stillHand=waiting&&i===5
 const pace=live?wave(4.8):0
 const smile=complete
 const blink=live&&cycle(3.3)>.957
 show('eyes',smile?0:1);show('happy',smile?1:0)
 show('mouth',active&&(!reduced||!smile)?1:0)
 P('mouth',move(0,93)+' scale(1 '+(1+pace*.46)+') '+move(0,-93))
 P(smile?'happy':'eyes',move(0,82)+' scale(1 '+(blink?.1:1)+') '+move(0,-82))
 P('head',turn(pace*3.8,81,112)+' '+move(0,-Math.abs(pace)*2))
 P('body',move(0,-Math.abs(pace)))
 P('hand',live&&!stillHand?move(i===5||i===7?3*wave(6):0,(i===5||i===7?4:2.3)*wave(10)):'')
 show('marks',active?(live?.68+wave(7)*.32:1):0)
 show('pulse',live?.66+.34*wave(6):.84)
 P('pulse',move(175,77)+' scale('+(1+pace*.35)+') '+move(-175,-77))
 P('log',live?move(0,-cycle(1)*6):'')
 P('glass',live?move(9*wave(3.4),6*wave(6.8))+' '+turn(6*pace,167,120):'')
 P('page',turn(live?-26-26*wave(4):0,166,140))
 const step=cycle(2)*2
 P('transfer',live?move(step*25,-33*(1-Math.abs(step-1))):'')
 P('file',move(0,live?12+12*wave(3.4):complete?22:0))
 show('light',active?1:.82)
 P('light',move(0,pace*4))
 for(let j=0;j<4;j++){
  const q=live?.68+.31*Math.sin(now*4-j*.75):1
  P('bar'+j,'translate(0 146) scale(1 '+q+') translate(0 -146)')
 }
 show('scan',live?1:0)
 P('scan',move(0,(.5-.5*wave(4))*53))
 P('clock',turn(live?8*wave(3):0,178,63))
 show('write',live&&!stillHand?.5+.45*wave(5):complete?1:.38)
 P('wrench',turn(live?-8+15*wave(6.5):0,99,137))
 for(let j=0;j<3;j++)show('led'+j,live&&Math.floor(cycle(.9)*3)!==j?.3:1)
 show('tick0',complete||active&&(!live||cycle(2.4)>.18)?1:.14)
 show('tick1',complete||active&&(!live||cycle(2.4)>.58)?1:.14)
}
window.botStudio.cast={defs,mascot,partsOf,motion}
})();
