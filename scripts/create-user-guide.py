from pathlib import Path
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT

OUT=Path('output/KIKI_Incident_AI_사용자_따라하기_안내서.docx')
OUT.parent.mkdir(parents=True,exist_ok=True)
d=Document();sec=d.sections[0]
sec.page_width=Inches(8.5);sec.page_height=Inches(11)
sec.top_margin=sec.bottom_margin=Inches(.55);sec.left_margin=sec.right_margin=Inches(.75)
for name in ['Normal','Title','Subtitle','Heading 1','Heading 2','List Bullet']:
 st=d.styles[name];st.font.name='Malgun Gothic';st.font.color.rgb=RGBColor(0,0,0)
 st.element.get_or_add_rPr().append(OxmlElement('w:rFonts'))
 for f in st.element.rPr.findall(qn('w:rFonts')):f.set(qn('w:eastAsia'),'맑은 고딕')
 st.paragraph_format.space_after=Pt(3)
d.styles['Normal'].font.size=Pt(11);d.styles['Normal'].paragraph_format.line_spacing=1.05
d.styles['Title'].font.size=Pt(23);d.styles['Title'].paragraph_format.space_after=Pt(10)
d.styles['Heading 1'].font.size=Pt(18);d.styles['Heading 1'].paragraph_format.space_after=Pt(9)
d.styles['Heading 2'].font.size=Pt(12);d.styles['Heading 2'].paragraph_format.space_before=Pt(6)
header=sec.header.paragraphs[0];header.text='KIKI Incident AI  |  사용자 따라하기';header.runs[0].font.size=Pt(9)
footer=sec.footer.paragraphs[0];footer.alignment=WD_ALIGN_PARAGRAPH.RIGHT
footer.add_run('2026년 10월 7일 기준  ·  ').font.size=Pt(9)
field=OxmlElement('w:fldSimple');field.set(qn('w:instr'),'PAGE');footer._p.append(field)

def p(text):return d.add_paragraph(text)
def step(n,title,body):
 v=d.add_paragraph();v.paragraph_format.keep_together=True
 v.add_run(f'{n}  {title}  ').bold=True;v.add_run(body);return v
def h(text):d.add_heading(text,2)
def table(headers,rows,widths):
 t=d.add_table(rows=1, cols=len(headers));t.alignment=WD_TABLE_ALIGNMENT.CENTER;t.autofit=False
 for i,width in enumerate(widths):t.columns[i].width=Inches(width)
 for i,v in enumerate(headers):t.rows[0].cells[i].text=v
 for values in rows:
  cells=t.add_row().cells
  for i,v in enumerate(values):cells[i].text=v
 for j,row in enumerate(t.rows):
  for i,c in enumerate(row.cells):
   c.width=Inches(widths[i]);c.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
   tcPr=c._tc.get_or_add_tcPr();m=OxmlElement('w:tcMar')
   for side,size in [('top',80),('bottom',80),('left',110),('right',110)]:
    el=OxmlElement('w:'+side);el.set(qn('w:w'),str(size));el.set(qn('w:type'),'dxa');m.append(el)
   tcPr.append(m)
   if j==0:
    shade=OxmlElement('w:shd');shade.set(qn('w:fill'),'EAF0F8');tcPr.append(shade)
   for paragraph in c.paragraphs:
    paragraph.paragraph_format.space_after=Pt(0)
    for run in paragraph.runs:run.font.size=Pt(10.5);run.bold=j==0
  row._tr.get_or_add_trPr().append(OxmlElement('w:cantSplit'))
 return t
def page(title):
 heading=d.add_heading(title,1)
 heading.paragraph_format.page_break_before=True

d.add_paragraph('KIKI Incident AI 사용 안내',style='Title')
p('서버를 등록하고 장애를 확인한 뒤 대응안을 실행하는 기본 절차입니다. 처음에는 노드 한 대로 따라하고, 실행 결과와 실제 복구 상태를 함께 확인하세요.')
p('접속 주소  https://incident-ai.lab.terminal-lab.kr')
h('1 로그인과 준비')
step(1,'로그인','왼쪽의 로그인 / 내 계정에서 관리자가 발급한 계정으로 로그인합니다. 계정이 없으면 관리자에게 요청하세요.')
step(2,'설정 확인','관리자는 설정의 Local LLM에서 API URL과 모델 이름을 확인하고 연결 테스트를 실행합니다. API 토큰을 사용하는 환경은 관리자가 전달한 토큰으로 인증합니다.')
p('노드 등록·설정 변경·실행 승인은 계정 권한에 따라 제한됩니다. SSH 계정, 포트와 비밀번호 또는 사용할 키를 준비하세요.')
h('2 노드 등록과 접속 확인')
step(1,'등록','노드 목록에서 호스트명과 IP 주소를 입력하고 노드 추가·수집을 누릅니다.')
step(2,'SSH 설정','등록한 노드의 상세를 펼쳐 SSH 접속 설정에서 계정과 포트를 저장합니다. 키를 사용하지 않으면 비밀번호를 입력합니다.')
step(3,'접속 확인','접속 준비 점검을 실행해 SSH·sudo·로그 수집 상태를 확인합니다. 서버 키가 확인되지 않았다면 서버 키 지문 확인으로 대상 서버인지 확인하세요.')
step(4,'수집 준비','설치가 필요하면 구성요소 설치를 진행합니다. 설치 완료 후에도 최근 로그와 지표가 들어오는지 확인합니다. 등록 내용은 노드 목록 → 노드 등록정보에서 볼 수 있습니다.')
p('여러 대를 등록할 때는 CSV 가져오기를 사용하세요. 여러 노드 SSH 접속에서 공통 프로필을 저장하고 선택한 노드에 적용할 수 있습니다. 비밀번호는 CSV에 넣지 않습니다.')
h('등록 후 확인할 항목')
table(['항목','확인 방법'],[
 ('노드 표시','노드 목록에 호스트명과 IP가 보이는지 확인'),
 ('최근 수집','최근 journal 수집 시각과 지표가 갱신되는지 확인'),
 ('현재 상태','장애·주의·정상·미수집 표시 확인. 미해결 건수는 현재 상태와 별도 기록입니다.')],[1.25,5.75])

page('장애 분석과 수동 복구')
p('장애 분석 → 대응안 생성 → 승인·점검 → 실행 → 실제 복구 확인 순서로 진행합니다.')
h('1 분석과 대응안 생성')
step(1,'장애 선택','장애목록의 노드 필터·검색으로 대상을 찾고 근거를 확인합니다.')
step(2,'장애 분석','장애 분석을 누르고 대응 필요성·런북 생성 가능 여부·다음 단계를 읽습니다. 새 근거 없이 반복 분석하지 않습니다.')
step(3,'대응안 생성','지원하는 Ansible Playbook·Shell script·OpenTofu를 선택해 장애 대응안 생성을 누릅니다. 내용과 대상 노드를 확인합니다.')
p('읽기 전용 조사안은 상태·로그 검사입니다. 복구 명령이 아니며 조사 결과를 바탕으로 재분석합니다.')
h('2 저장된 작업 실행')
step(1,'작업 열기','장애목록 → 생성 작업 → 실행 전에서 작업을 선택하고 저장된 코드 검토를 엽니다.')
step(2,'승인과 점검','필요한 제안 승인을 기록하고 실행 전 점검을 통과한 뒤 선택 작업 실행을 누릅니다. 승인자는 로그인 사용자로 기록됩니다.')
step(3,'결과 확인','작업 상세 또는 기록조회에서 출력·종료 코드를 봅니다. 조사안은 SSH 조사 실행을 사용하며 복구 완료로 처리하지 않습니다.')
step(4,'복구 확인','실행 후 서비스·HTTP 검사 결과와 실제 복구 확인·완료 상태를 확인합니다. 검증 실패 시 실행완료와 장애 해결완료를 구분하세요.')
table(['표시','의미'],[
 ('실행 전','아직 실행하지 않았거나 승인·사전 점검이 필요한 작업'),
 ('실행완료','명령 실행 결과가 기록됨. 실제 복구 여부는 별도 확인'),
 ('복구 확인 완료','지원하는 서비스 상태 등 복구 검증을 통과함'),
 ('사용자 수동 검증 필요','자동으로 원인·해결을 확정하지 못함. 근거를 추가 확인')],[1.65,5.35])
h('3 해결 지식 남기기')
p('실제 해결을 확인한 뒤 원본 장애에 과정·결과를 적고 검증된 해결 지식 저장을 누릅니다. 담당자는 로그인 사용자로 기록되며 해결 지식(KB)에서 사례를 조회할 수 있습니다.')

page('상시 감시와 AI 대화')
h('1 노드와 에이전트 상태 확인')
step(1,'관제 열기','상시 AI 감시에서 노드 이름·상태·환경·역할·서비스 그룹으로 대상을 좁힙니다.')
step(2,'대상 선택','노드의 대화 · 작업 보기를 누릅니다. 에이전트 흐름에서 SSH 접근과 서버 내부 분석을 구분합니다.')
step(3,'그룹 설정','관제 그룹 · 복구 검증 · 보안 조치 기록에서 그룹을 저장합니다. 별표 즐겨찾기는 이 브라우저에 저장됩니다.')
h('2 특정 장애를 지정해 질문하기')
step(1,'검색','대화창에서 @를 입력하고 노드 이름 또는 장애 ID로 장애를 찾습니다. 선택 노드에 결과가 없으면 전체 노드 검색을 사용하세요.')
step(2,'선택','장애를 선택해 요약을 읽고 질문 보내기 또는 Enter로 전송합니다. Shift+Enter는 줄바꿈입니다.')
step(3,'근거 확인','답변의 답변 근거를 펼쳐 조회 시각·원본 장애·근거 ID·확인 제한을 확인합니다. AI에게 묻기 메뉴에서도 같은 대화를 사용할 수 있습니다.')
p('질문 예시  “이 장애의 복구를 막는 조건과 다음 확인 순서를 알려주세요.”')
h('3 오토파일럿 사용')
step(1,'정책 저장','오토파일럿 → 실행 정책에서 관리자가 활성화·모드·허용 노드·제외 서비스·시간 범위를 저장합니다.')
table(['단계','동작'],[
 ('하','관찰·제안 중심'),('중','승인한 작업을 자동 실행'),('상','관리자 정책 범위 안에서 자율 복구')],[.65,6.35])
step(2,'진행 확인','오토파일럿·자동 작업 기록에서 진행·보류 이유를 봅니다. 조건 미충족의 안내 링크로 이동해 조치하세요.')
step(3,'복구 후 관찰','상시 AI 감시의 관제 기록에서 전후 상태·지표를 봅니다. 복구 후 1분 간격 3회 재발을 관찰하고 재발은 새 장애로 남깁니다.')
p('장애율 0%는 목표입니다. 긴급 중지 후에도 원격 프로세스 종료는 별도 확인하세요.')

page('모니터링과 보안 검사')
h('1 모니터링 구성과 그래프 확인')
step(1,'요청 입력','모니터링에서 대상 노드를 선택하고 원하는 지표와 기준을 자연어로 입력합니다. 예: “node-1 메모리 사용률을 감시하고 90% 이상이면 경고해줘.”')
step(2,'구성 검토','설치 파일과 대상·지표·임계값을 검토합니다. 실행 전 점검을 통과한 뒤 검토한 구성 실행을 누릅니다.')
step(3,'데이터 확인','설치·수집·규칙·화면 연결 상태와 실제 그래프를 봅니다. 최초 데이터는 수집 주기만큼 기다려야 할 수 있습니다.')
p('그래프가 비면 수집 검증 메시지를 봅니다. 설치 성공과 실제 데이터 수집은 별개입니다.')
h('2 Daybreak 보안 검사')
step(1,'검사 활성화','관리자가 설정 → Daybreak에서 활성화, 검사 주기와 대상 노드를 저장합니다. 바로 확인하려면 지금 검사를 누릅니다.')
step(2,'발견 내용 확인','발견 사항·근거·권장 조치·검사 제한을 읽습니다. Daybreak는 보안 설정을 자동 변경하지 않습니다.')
step(3,'조치 기록','상시 AI 감시의 관제 기록에서 미조치 → 검토 중 → 조치 후 재검사 대기로 관리하고 재검사합니다. 예외는 사유·만료 시각이 필요하며 최대 90일입니다.')
p('재검사에 성공하고 해당 문제가 없어야 해결로 바뀝니다. 재발하면 미조치로 돌아갑니다.')
h('3 막혔을 때 확인할 곳')
table(['상황','다음 확인'],[
 ('실행 버튼 비활성','로그인 권한, SSH·sudo, 승인, 사전 점검, 대응안 종류를 확인'),
 ('읽기 전용 조사안만 생성','SSH 조사 실행 결과와 journal을 확인한 뒤 최신 근거로 재분석'),
 ('작업 중단 또는 취소','관제 기록의 원격 상태 재확인 사용. 확인 없이 같은 명령을 반복 실행하지 않음'),
 ('AI 답변 없음 또는 그래프 없음','설정의 LLM 연결 테스트 또는 모니터링의 수집 검증 메시지 확인')],[2.0,5.0])
h('시험 시연')
p('설정 → 데모에서 시연합니다. 실제 카오스 실행 전 시험 노드·횟수를 확인하세요. 시험 서비스 복구와 업무 서비스 복구는 별개입니다.')

d.core_properties.title='KIKI Incident AI 사용자 따라하기 안내서'
d.core_properties.subject='노드 등록 장애 분석 수동 복구 상시 감시 모니터링 보안 검사'
d.core_properties.author='Terminal Lab'

for style in d.styles:
 for el in list(style.element.iter(qn('w:pBdr'))):el.getparent().remove(el)
for paragraph in d.paragraphs:
 for el in list(paragraph._p.iter(qn('w:pBdr'))):el.getparent().remove(el)
d.save(OUT)
print(OUT.resolve())
