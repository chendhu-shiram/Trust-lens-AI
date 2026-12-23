const page = document.body.dataset.page;
const csrf = document.body.dataset.csrf;
const $ = id => document.getElementById(id);
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
const telugu = {
  'Language':'భాష',
  'Think Before You Trust':'నమ్మే ముందు పరిశీలించండి',
  'AI-powered multimodal fraud and risk analysis':'వివిధ ఆధారాలతో మోసం మరియు ప్రమాద విశ్లేషణ',
  'What would you like to analyze?':'మీరు ఏమి విశ్లేషించాలనుకుంటున్నారు?',
  'Select one analyzer to get started.':'ప్రారంభించడానికి ఒక విశ్లేషణను ఎంచుకోండి.',
  'Universal Smart Scanner':'సమగ్ర స్మార్ట్ స్కానర్',
  'Message Analyzer':'సందేశ విశ్లేషణ',
  'Job & Internship Analyzer':'ఉద్యోగం మరియు ఇంటర్న్‌షిప్ విశ్లేషణ',
  'Website & URL Analyzer':'వెబ్‌సైట్ మరియు URL విశ్లేషణ',
  'URL Analyzer':'URL విశ్లేషణ',
  'Image Forensics':'చిత్ర పరిశీలన',
  'Document Forensics':'పత్ర పరిశీలన',
  'Scan History & Reports':'స్కాన్ చరిత్ర మరియు నివేదికలు',
  'Model Performance':'మోడల్ పనితీరు',
  'Job':'ఉద్యోగం', 'Internship':'ఇంటర్న్‌షిప్', 'Recruitment':'నియామకం',
  'Analyze':'విశ్లేషించండి',
  'Analyze Message':'సందేశాన్ని విశ్లేషించండి',
  'Upload evidence':'ఆధారాన్ని అప్‌లోడ్ చేయండి',
  'Choose files or drop them here':'ఫైళ్లను ఎంచుకోండి లేదా ఇక్కడ ఉంచండి',
  'Text or URL':'వచనం లేదా URL',
  'Website URL':'వెబ్‌సైట్ URL',
  'Message':'సందేశం',
  'Offer type (optional)':'ఆఫర్ రకం (ఐచ్ఛికం)',
  'Detect automatically':'స్వయంచాలకంగా గుర్తించండి',
  'Job offer':'ఉద్యోగ ఆఫర్',
  'Internship offer':'ఇంటర్న్‌షిప్ ఆఫర్',
  'Related evidence':'సంబంధిత ఆధారాలు',
  'Warning Signals':'హెచ్చరిక సంకేతాలు',
  'Safe Action':'సురక్షిత చర్య',
  'Gemini AI Explanation':'జెమినీ AI వివరణ',
  'View Technical Details':'సాంకేతిక వివరాలు చూడండి',
  'Download PDF Report':'PDF నివేదిక డౌన్‌లోడ్',
  'Back to analyzers':'విశ్లేషణలకు తిరిగి',
  'HIGH RISK':'అధిక ప్రమాదం',
  'MEDIUM RISK':'మధ్యస్థ ప్రమాదం',
  'NEEDS VERIFICATION':'ధృవీకరణ అవసరం',
  'LOW RISK':'తక్కువ ప్రమాదం',
  'INCONCLUSIVE':'తగిన ఆధారాలు లేవు',
  'Advance fee request':'ముందస్తు రుసుము అభ్యర్థన',
  'Advance fee or deposit request':'ముందస్తు రుసుము లేదా డిపాజిట్ అభ్యర్థన',
  'Urgency or pressure':'తక్షణ ఒత్తిడి',
  'Unusual selection promise':'అసాధారణ ఎంపిక హామీ',
  'Threatening language':'బెదిరింపు భాష',
  'Requests an OTP':'OTP కోరుతోంది',
  'Requests a password':'పాస్‌వర్డ్ కోరుతోంది',
  'Requests a PIN':'PIN కోరుతోంది',
  'Requests card information':'కార్డు వివరాలు కోరుతోంది',
  'No matching warning signals detected.':'హెచ్చరిక సంకేతాలు గుర్తించబడలేదు.',
  'No scans yet. Choose an analyzer above to begin.':'ఇంకా స్కాన్లు లేవు. ప్రారంభించడానికి పై విశ్లేషణను ఎంచుకోండి.',
  'Paste a suspicious message here...':'అనుమానాస్పద సందేశాన్ని ఇక్కడ అతికించండి...',
  'Paste the content you want to analyze':'విశ్లేషించాల్సిన విషయాన్ని ఇక్కడ అతికించండి'
};
Object.assign(telugu, {
  'Combine text, links and files in one investigation.':'ఒకే విశ్లేషణలో వచనం, లింకులు మరియు ఫైళ్లను కలపండి.',
  'Check suspicious SMS, emails and messages.':'అనుమానాస్పద SMS, ఇమెయిళ్లు మరియు సందేశాలను పరిశీలించండి.',
  'Review recruitment offers and payment requests.':'నియామక ఆఫర్లు మరియు చెల్లింపు అభ్యర్థనలను పరిశీలించండి.',
  'Inspect suspicious website addresses safely.':'అనుమానాస్పద వెబ్‌సైట్ చిరునామాలను సురక్షితంగా పరిశీలించండి.',
  'Inspect images, screenshots, text and QR codes.':'చిత్రాలు, స్క్రీన్‌షాట్‌లు, వచనం మరియు QR కోడ్‌లను పరిశీలించండి.',
  'Review PDF, DOCX and TXT evidence.':'PDF, DOCX మరియు TXT ఆధారాలను పరిశీలించండి.',
  'Your scan overview':'మీ స్కాన్ సారాంశం', 'View history →':'చరిత్ర చూడండి →',
  'Total scans':'మొత్తం స్కాన్లు', 'High risk':'అధిక ప్రమాదం', 'Medium risk':'మధ్యస్థ ప్రమాదం',
  'Needs verification':'ధృవీకరణ అవసరం', 'Low risk':'తక్కువ ప్రమాదం', 'Inconclusive':'తగిన ఆధారాలు లేవు',
  'Your recent scans and downloadable reports.':'మీ ఇటీవలి స్కాన్లు మరియు డౌన్‌లోడ్ నివేదికలు.',
  'Search':'వెతకండి', 'Risk':'ప్రమాదం', 'Sort':'క్రమం', 'Filter':'ఫిల్టర్',
  'Previous':'మునుపటి', 'Next':'తదుపరి', 'Delete':'తొలగించు',
  'View details':'వివరాలు చూడండి', 'PDF report':'PDF నివేదిక',
  'All':'అన్నీ', 'Newest':'కొత్తవి మొదట', 'Oldest':'పాతవి మొదట', 'Highest score':'ఎక్కువ స్కోరు',
  'Measured results for the SMS spam classifier. These do not measure overall fraud detection.':'SMS స్పామ్ వర్గీకరణ మోడల్ కొలిచిన ఫలితాలు. ఇవి మొత్తం మోసం గుర్తింపు సామర్థ్యాన్ని సూచించవు.',
  'Accuracy':'ఖచ్చితత్వం', 'Precision':'నిర్దిష్టత', 'Recall':'గుర్తింపు రేటు',
  'F1':'F1', 'No evaluated model available':'మూల్యాంకనం చేసిన మోడల్ అందుబాటులో లేదు',
  'Local rules remain active. No model accuracy is claimed.':'స్థానిక నియమాలు పనిచేస్తున్నాయి. మోడల్ ఖచ్చితత్వంపై వాదన లేదు.',
  'Add text':'వచనం జోడించండి', 'Remove selected file':'ఎంచుకున్న ఫైల్‌ను తొలగించండి',
  'Extracted Text Preview':'సేకరించిన వచనం నమూనా', 'Decoded QR Content':'డీకోడ్ చేసిన QR సమాచారం',
  'Rule-based Risk Score':'నియమ ఆధారిత ప్రమాద స్కోరు', 'Insufficient evidence':'తగిన ఆధారాలు లేవు',
  'Gemini explanation based on redacted findings.':'రహస్య వివరాలు తొలగించిన సంకేతాల ఆధారంగా జెమినీ వివరణ.',
  'Local explanation shown because Gemini is not configured or unavailable.':'జెమినీ అందుబాటులో లేనందున స్థానిక వివరణ చూపబడింది.',
  'Assessment:':'అంచనా:', 'Main Reasons:':'ప్రధాన కారణాలు:', 'Verify:':'ధృవీకరించండి:',
  'Safe Action:':'సురక్షిత చర్య:',
  'Requests identity documents or numbers':'గుర్తింపు పత్రాలు లేదా సంఖ్యలు కోరుతోంది',
  'Requests bank or payment details':'బ్యాంకు లేదా చెల్లింపు వివరాలు కోరుతోంది',
  'Requests proof of payment':'చెల్లింపు రుజువు కోరుతోంది',
  'Shortened or redirecting URL hides its destination':'చిన్న URL గమ్యాన్ని దాచవచ్చు',
  'Reserved documentation IP address':'పత్రాల కోసం కేటాయించిన IP చిరునామా'
  ,'dashboard':'హోమ్', 'scanner':'సమగ్ర స్కానర్', 'message':'సందేశం', 'url':'URL', 'job':'ఉద్యోగం', 'internship':'ఇంటర్న్‌షిప్', 'image':'చిత్రం', 'document':'పత్రం', 'investigation':'సమగ్ర పరిశీలన'
  ,'Analyze text, links, images or documents. Add related evidence to compare details.':'వచనం, లింకులు, చిత్రాలు లేదా పత్రాలను విశ్లేషించండి. వివరాలు పోల్చడానికి సంబంధిత ఆధారాలు జోడించండి.'
  ,'Enter a website address to inspect it without opening the destination.':'గమ్యాన్ని తెరవకుండా వెబ్‌సైట్ చిరునామాను పరిశీలించండి.'
  ,'Paste a suspicious SMS, email or message, or upload a screenshot.':'అనుమానాస్పద SMS, ఇమెయిల్ లేదా సందేశాన్ని అతికించండి.'
  ,'Paste a job or internship offer. The offer type is detected automatically, or you can choose it.':'ఉద్యోగం లేదా ఇంటర్న్‌షిప్ ఆఫర్‌ను అతికించండి. రకాన్ని స్వయంచాలకంగా గుర్తిస్తాం లేదా మీరు ఎంచుకోవచ్చు.'
  ,'Upload a PNG, JPEG or WebP image to inspect its metadata, text and QR codes.':'PNG, JPEG లేదా WebP చిత్రంలోని మెటాడేటా, వచనం మరియు QR కోడ్‌లను పరిశీలించండి.'
  ,'Upload a PDF, DOCX or TXT document to extract evidence and warning signals.':'PDF, DOCX లేదా TXT పత్రంలోని ఆధారాలు మరియు హెచ్చరిక సంకేతాలను పరిశీలించండి.'
  ,'← Back to analyzers':'← విశ్లేషణలకు తిరిగి'
  ,'No scans match your filters.':'మీ ఫిల్టర్లకు సరిపడే స్కాన్లు లేవు.'
  ,'No stored findings.':'నిల్వ చేసిన సంకేతాలు లేవు.'
  ,'Delete this scan and its report?':'ఈ స్కాన్ మరియు నివేదికను తొలగించాలా?'
  ,'QR destinations are never opened and payments are never initiated.':'QR గమ్యాలు తెరవబడవు; చెల్లింపులు ప్రారంభించబడవు.'
  ,'Prize or lottery claim':'బహుమతి లేదా లాటరీ వాదన'
  ,'Pressure or payment deadline':'చెల్లింపు గడువు ఒత్తిడి'
  ,'Recruiter uses a personal email service':'నియామకుడు వ్యక్తిగత ఇమెయిల్ సేవ వాడుతున్నారు'
  ,'Unusual compensation claim':'అసాధారణ వేతన వాదన'
  ,'Embedded URL has warning signs':'సందేశంలోని URLలో హెచ్చరిక సంకేతాలు ఉన్నాయి'
  ,'Reply-To domain differs from From domain':'ప్రత్యుత్తర డొమైన్ పంపినవారి డొమైన్‌తో సరిపోలలేదు'
  ,'Unencrypted HTTP':'ఎన్‌క్రిప్షన్ లేని HTTP'
  ,'Embedded credentials':'URLలో లాగిన్ వివరాలు ఉన్నాయి'
  ,'Unusual network port':'అసాధారణ నెట్‌వర్క్ పోర్ట్'
  ,'Internationalized domain':'అంతర్జాతీయ అక్షరాల డొమైన్'
  ,'Encoded URL characters':'URLలో ఎన్‌కోడ్ చేసిన అక్షరాలు ఉన్నాయి'
  ,'Unusually long URL':'అసాధారణంగా పొడవైన URL'
  ,'IP address used as host':'హోస్ట్‌గా IP చిరునామా ఉంది'
  ,'Loopback address':'లోకల్ లూప్‌బ్యాక్ చిరునామా'
  ,'Link-local address':'స్థానిక లింక్ చిరునామా'
  ,'Private network address':'ప్రైవేట్ నెట్‌వర్క్ చిరునామా'
  ,'Reserved non-public IP address':'పబ్లిక్ కాని కేటాయించిన IP చిరునామా'
  ,'Private or local address':'ప్రైవేట్ లేదా స్థానిక చిరునామా'
  ,'Sensitive action wording':'సున్నితమైన చర్య సూచించే పదాలు'
  ,'URL contains a redirect destination':'URLలో మళ్లింపు గమ్యం ఉంది'
  ,'Several subdomain levels':'అనేక సబ్‌డొమైన్ స్థాయిలు ఉన్నాయి'
  ,'Brand name appears in an unrelated domain':'సంబంధం లేని డొమైన్‌లో బ్రాండ్ పేరు ఉంది'
  ,'Different domains appear across evidence':'ఆధారాల్లో వేర్వేరు డొమైన్లు ఉన్నాయి'
  ,'A payment identifier appears with an advance fee request':'ముందస్తు రుసుము అభ్యర్థనతో చెల్లింపు చిరునామా ఉంది'
  ,'QR destination has URL warning indicators':'QR గమ్య URLలో హెచ్చరిక సంకేతాలు ఉన్నాయి'
  ,'QR contains a UPI payment request':'QRలో UPI చెల్లింపు అభ్యర్థన ఉంది'
  ,'Message resembles SMS spam examples':'సందేశం SMS స్పామ్ నమూనాలను పోలి ఉంది'
  ,'Sign in':'సైన్ ఇన్'
  ,'Sign out':'సైన్ అవుట్'
  ,'Create account':'ఖాతా సృష్టించండి'
  ,'Email':'ఇమెయిల్'
  ,'Password':'పాస్‌వర్డ్'
  ,'Already have an account? Sign in':'ఖాతా ఉందా? సైన్ ఇన్ చేయండి'
  ,'Need an account? Create one':'ఖాతా లేదా? కొత్త ఖాతా సృష్టించండి'
  ,'Save your scan history and language preference on this device and future sign-ins.':'మీ స్కాన్ చరిత్ర మరియు భాష ఎంపికను భవిష్యత్తు సైన్ ఇన్‌ల కోసం భద్రపరచండి.'
  ,'Enter a valid email and a password of at least 8 characters.':'సరైన ఇమెయిల్ మరియు కనీసం 8 అక్షరాల పాస్‌వర్డ్ ఇవ్వండి.'
  ,'Passwords do not match.':'పాస్‌వర్డ్‌లు సరిపోలలేదు.'
  ,'Enter your name.':'మీ పేరు నమోదు చేయండి.'
  ,'At least 8 characters.':'కనీసం 8 అక్షరాలు.'
  ,'Name':'పేరు'
  ,'Confirm password':'పాస్‌వర్డ్ నిర్ధారించండి'
  ,'Create your account':'మీ ఖాతాను సృష్టించండి'
  ,'Welcome back':'తిరిగి స్వాగతం'
  ,'Full name':'పూర్తి పేరు'
  ,'Email address':'ఇమెయిల్ చిరునామా'
  ,"Don't have an account? Create account":'ఖాతా లేదా? ఖాతా సృష్టించండి'
  ,'My scan history':'నా స్కాన్ చరిత్ర'
  ,'Show password':'పాస్‌వర్డ్ చూపించు'
  ,'Hide password':'పాస్‌వర్డ్ దాచు'
  ,'Show confirm password':'నిర్ధారణ పాస్‌వర్డ్ చూపించు'
  ,'Hide confirm password':'నిర్ధారణ పాస్‌వర్డ్ దాచు'
  ,'An account with this email already exists.':'ఈ ఇమెయిల్‌తో ఖాతా ఇప్పటికే ఉంది.'
  ,'Invalid email or password.':'ఇమెయిల్ లేదా పాస్‌వర్డ్ సరైంది కాదు.'
  ,'Provide text, a URL, or a file.':'వచనం, URL లేదా ఫైల్ ఇవ్వండి.'
  ,'Enter content to scan.':'స్కాన్ చేయడానికి విషయం ఇవ్వండి.'
  ,'Input exceeds 20,000 characters.':'వచనం 20,000 అక్షరాలు మించకూడదు.'
  ,'Invalid URL.':'చెల్లని URL.'
  ,'Only HTTP and HTTPS URLs are supported.':'HTTP మరియు HTTPS URLలు మాత్రమే అనుమతించబడతాయి.'
  ,'File is empty or exceeds the upload limit.':'ఫైల్ ఖాళీగా ఉంది లేదా పరిమితిని మించింది.'
  ,'Supported files: PNG, JPEG, WebP, PDF, DOCX and TXT.':'PNG, JPEG, WebP, PDF, DOCX మరియు TXT ఫైళ్లకు మాత్రమే మద్దతు ఉంది.'
  ,'The image cannot be decoded.':'చిత్రాన్ని చదవలేకపోయాం.'
  ,'The PDF cannot be read.':'PDF చదవలేకపోయాం.'
  ,'The DOCX cannot be read.':'DOCX చదవలేకపోయాం.'
  ,'Scan failed':'స్కాన్ విఫలమైంది.'
});
const selectedLanguage = document.body.dataset.userLanguage || localStorage.getItem('trustlens-language');
const language = selectedLanguage === 'te' ? 'te' : 'en';
const tr = value => language === 'te' ? (telugu[value] || value) : value;
function translateStatic(){
  document.documentElement.lang=language;
  const selector=$('language-select'); if(selector) selector.value=language;
  if($('auth-language')) $('auth-language').value=language;
  if(language!=='te') return;
  const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
  while(walker.nextNode()){
    const node=walker.currentNode, original=node.textContent.trim();
    if(original && telugu[original] && !node.parentElement.closest('script,style,textarea,pre')) node.textContent=node.textContent.replace(original,telugu[original]);
  }
  document.querySelectorAll('[placeholder]').forEach(element=>{element.placeholder=tr(element.placeholder)});
}
document.addEventListener('DOMContentLoaded',()=>{translateStatic();$('language-select')?.addEventListener('change',async event=>{
  const chosen=event.target.value;localStorage.setItem('trustlens-language',chosen);
  if(document.body.dataset.signedIn==='1') await fetch('/api/preferences/language',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({language:chosen})});
  location.reload();
})});
const scanners = {
  scanner: {title:'Universal Smart Scanner', category:'auto', description:'Analyze text, links, images or documents. Add related evidence to compare details.'},
  'url-scanner': {title:'URL Analyzer', category:'url', description:'Enter a website address to inspect it without opening the destination.'},
  'message-scanner': {title:'Message Analyzer', category:'message', description:'Paste a suspicious SMS, email or message, or upload a screenshot.'},
  'job-scanner': {title:'Job & Internship Analyzer', category:'recruitment', description:'Paste a job or internship offer. The offer type is detected automatically, or you can choose it.'},
  'image-forensics': {title:'Image Forensics', category:'image', description:'Upload a PNG, JPEG or WebP image to inspect its metadata, text and QR codes.'},
  'document-forensics': {title:'Document Forensics', category:'document', description:'Upload a PDF, DOCX or TXT document to extract evidence and warning signals.'}
};
function riskClass(risk){return {'High Risk':'high','Medium Risk':'medium','Needs Verification':'verify','Low Risk':'low','Inconclusive':'inconclusive'}[risk]||'inconclusive';}
function riskLabel(risk){return tr(String(risk||'Inconclusive').toUpperCase());}
function rowHtml(row){return `<div class="history-row"><div><strong>${escapeHtml(tr(row.category))}</strong><small>${escapeHtml(row.created_at)} · #${row.id}</small></div><span class="risk-chip ${riskClass(row.risk)}">${escapeHtml(riskLabel(row.risk))}</span></div>`;}

async function loadDashboard(){
  const response = await fetch('/api/dashboard'); const data = await response.json();
  $('total').textContent = data.total;
  $('high').textContent = data.counts['High Risk'] || 0;
  $('medium').textContent = data.counts['Medium Risk'] || 0;
  $('verification').textContent = data.counts['Needs Verification'] || 0;
  $('low').textContent = data.counts['Low Risk'] || 0;
  $('inconclusive').textContent = data.counts.Inconclusive || 0;
  $('recent').innerHTML = data.recent.length ? data.recent.map(rowHtml).join('') : 'No scans yet. Choose an analyzer above to begin.';
  translateStatic();
}

let previewUrl = null;
function previewFiles(){
  if(previewUrl) URL.revokeObjectURL(previewUrl);
  const files = [...$('files').files];
  $('file-preview').innerHTML = files.map(file => `<div class="file-pill">${escapeHtml(file.name)} <small>${Math.ceil(file.size/1024)} KB</small></div>`).join('');
  if(files.length && files[0].type.startsWith('image/')){previewUrl = URL.createObjectURL(files[0]); const image = document.createElement('img'); image.className='evidence-image'; image.alt='Selected image preview'; image.src=previewUrl; $('file-preview').append(image);}
  if(files.length){const remove=document.createElement('button');remove.type='button';remove.className='text-button';remove.textContent='Remove selected file';remove.addEventListener('click',()=>{$('files').value='';previewFiles()});$('file-preview').append(remove);}
  if(files.length > 3) $('file-preview').innerHTML += '<p class="error">Only the first three files will be analyzed.</p>';
}
function initScanner(){
  const config = scanners[page];
  $('scan-title').textContent = tr(config.title);
  $('scan-description').textContent = tr(config.description);
  $('category').value = config.category;
  if(page === 'job-scanner'){
    $('job-mode-wrap').hidden = false;
    if(new URLSearchParams(location.search).get('mode') === 'internship') $('job-mode').value = 'internship';
    const setMode = () => {$('category').value=$('job-mode').value;};
    $('job-mode').addEventListener('change', setMode); setMode();
  }
  if(['image-forensics','document-forensics'].includes(page)){$('content').hidden=true;$('content-label').hidden=true;}
  if(page === 'url-scanner'){$('content-label').textContent='Website URL';$('content').placeholder='https://example.com';$('dropzone').hidden=true;$('file-label').hidden=true;}
  if(page === 'message-scanner'){$('content-label').textContent=tr('Message');$('content').placeholder=tr('Paste a suspicious message here...');$('dropzone').hidden=true;$('file-label').hidden=true;$('submit').textContent=tr('Analyze Message');}
  if(page === 'image-forensics') $('files').accept='image/png,image/jpeg,image/webp';
  if(page === 'document-forensics') $('files').accept='.pdf,.docx,.txt';
  $('files').addEventListener('change', previewFiles);
  const zone=$('dropzone');
  zone.addEventListener('dragover',event=>{event.preventDefault();zone.classList.add('dragging')});
  zone.addEventListener('dragleave',()=>zone.classList.remove('dragging'));
  zone.addEventListener('drop',event=>{event.preventDefault();zone.classList.remove('dragging');$('files').files=event.dataTransfer.files;previewFiles()});
  $('add-evidence')?.addEventListener('click',()=>{if($('extra-inputs').children.length>=3)return;const label=document.createElement('label');label.textContent='Related text evidence';const area=document.createElement('textarea');area.name='extra_content';area.rows=4;area.maxLength=20000;label.append(area);$('extra-inputs').append(label);});
  $('scan-form').addEventListener('submit',submitScan);
  const savedId=new URLSearchParams(location.search).get('scan');
  if(/^\d+$/.test(savedId||'')) fetch(`/api/scans/${savedId}`).then(response=>response.ok?response.json():null).then(data=>{if(data)renderResult(data)});
}
function localExplanation(data){
  if(language==='te'){
    const reasons=data.findings.length?data.findings.map(item=>tr(item.title)).join('; '):tr('No matching warning signals detected.');
    return `అంచనా:\n${riskLabel(data.risk)}${data.score===null?'':` · ${data.score}/100`}. ఇది మోసం జరిగే సంభావ్యత కాదు.\n\nప్రధాన కారణాలు:\n${reasons}\n\nధృవీకరించండి:\nపంపినవారి, సంస్థ మరియు వాదనలను స్వతంత్ర అధికారిక మూలం ద్వారా ధృవీకరించండి.\n\nసురక్షిత చర్య:\nచెల్లించే లేదా రహస్య సమాచారం పంచుకునే ముందు స్వతంత్రంగా ధృవీకరించండి.`;
  }
  const reasons=data.findings.length?data.findings.map(item=>item.title).join('; '):'No configured warning signal was found in the available evidence.';
  return `Assessment:\n${riskLabel(data.risk)}${data.score===null?'':` with a heuristic score of ${data.score}/100`}. This is not a probability.\n\nMain Reasons:\n${reasons}\n\nVerify:\nCheck the sender, organization and claims through an independent official source.\n\nSafe Action:\n${data.recommendation}`;
}
function renderResult(data){
  const title=page==='job-scanner'?data.category==='internship'?'Internship':data.category==='job'?'Job':'Recruitment':$('scan-title').textContent.replace(' Analyzer','');
  const reportTitle=language==='te'?`${tr(title)} ప్రమాద నివేదిక`:`${title} Risk Report`;
  const warnings=data.findings.length?`<ul class="warning-list">${data.findings.map(item=>`<li>${escapeHtml(tr(item.title))}${item.evidence?` <small>(${escapeHtml(item.evidence)})</small>`:''}</li>`).join('')}</ul>`:`<p>${escapeHtml(tr('No matching warning signals detected.'))}</p>`;
  const geminiMatches=data.ai_explanation?.status==='available' && (data.ai_explanation.language||'en')===language;
  const explanation=geminiMatches?data.ai_explanation.text:localExplanation(data);
  const source=geminiMatches?'Gemini explanation based on redacted findings.':'Local explanation shown because Gemini is not configured or unavailable.';
  const extracted=data.details?.extracted_text?`<div class="extracted"><h3>Extracted Text Preview</h3><pre>${escapeHtml(data.details.extracted_text)}</pre></div>`:'';
  const decoded=data.details?.qr_analysis?.length?`<h3>Decoded QR Content</h3><ul class="warning-list">${data.details.qr_analysis.map(item=>`<li>${escapeHtml(item.type.replaceAll('_',' '))}: ${escapeHtml(item.type==='upi_payment'?`Payee ${item.payee}; amount ${item.amount||'not specified'} ${item.currency||''}; identity unverified`:item.value||'See technical details')}</li>`).join('')}</ul><p class="note">QR destinations are never opened and payments are never initiated.</p>`:'';
  const imageAssessment=page==='image-forensics'&&data.details?.image_assessment?`<h3>${language==='te'?'చిత్ర పరిశీలన':'Image Forensics Assessment'}</h3><div class="evidence-layout">${[['origin','Image origin','చిత్ర మూలం'],['manipulation','Manipulation indicators','మార్పుల సూచనలు'],['authenticity','Authenticity','ప్రామాణికత'],['content_fraud_risk','Content fraud risk','కంటెంట్ మోసం ప్రమాదం']].map(([key,en,te])=>{const item=data.details.image_assessment[key];return `<div><strong>${language==='te'?te:en}</strong><p>${escapeHtml(tr(item.status))}: ${escapeHtml(item.evidence)}</p></div>`}).join('')}</div>`:'';
  const technical=data.details?`<details><summary>View Technical Details</summary><pre>${escapeHtml(JSON.stringify(data.details,null,2))}</pre><p class="note">${escapeHtml(data.limitations)} ${escapeHtml(data.verification||'')}</p></details>`:'';
  $('result').innerHTML=`<h2>${escapeHtml(reportTitle)}</h2><div class="risk-title ${riskClass(data.risk)}">${escapeHtml(riskLabel(data.risk))}</div><div class="score">${escapeHtml(tr('Rule-based Risk Score'))}: ${data.score===null?escapeHtml(tr('Insufficient evidence')):`${data.score}/100`}</div>${imageAssessment}<div class="evidence-layout">${extracted}<div><h3>Warning Signals</h3>${warnings}<h3>Safe Action</h3><p>${escapeHtml(language==='te'?'ముఖ్యమైన చర్యకు ముందు స్వతంత్ర అధికారిక మూలం ద్వారా ధృవీకరించండి.':data.recommendation)}</p></div></div>${decoded}<h3>Gemini AI Explanation</h3><p class="ai-state">${escapeHtml(source)}</p><div class="ai-copy">${escapeHtml(explanation)}</div>${technical}<div class="result-actions"><a class="secondary" href="/api/scans/${data.id}/report?lang=${language}">Download PDF Report</a><a class="secondary" href="/dashboard">Back to analyzers</a></div>`;
  $('result').hidden=false;translateStatic();$('result').scrollIntoView({behavior:'smooth',block:'start'});
}
async function submitScan(event){
  event.preventDefault();const button=$('submit');button.disabled=true;$('busy').textContent='Analyzing evidence…';if($('loading-logo'))$('loading-logo').hidden=false;$('result').hidden=true;
  try{const body=new FormData(event.target);body.set('language',language);const response=await fetch('/api/scan',{method:'POST',headers:{'X-CSRF-Token':csrf},body});const data=await response.json();if(!response.ok)throw Error(data.error||'Scan failed');const url=new URL(location.href);url.searchParams.set('scan',data.id);history.replaceState(null,'',url);renderResult(data);}
  catch(error){$('result').innerHTML=`<p class="error" role="alert">${escapeHtml(tr(error.message))}</p>`;$('result').hidden=false;}
  finally{button.disabled=false;$('busy').textContent='';if($('loading-logo'))$('loading-logo').hidden=true;}
}
let historyPage=1,historyTotal=0;
async function loadHistory(){
  const form=new FormData($('history-filter'));
  const params=new URLSearchParams({page:historyPage,q:form.get('q')||'',risk:form.get('risk')||'',sort:form.get('sort')||'newest'});
  const data=await(await fetch('/api/scans?'+params)).json();historyTotal=data.total;
  $('history-list').innerHTML=data.items.length?data.items.map(row=>`<div class="history-item">${rowHtml(row)}<div class="history-actions"><button type="button" data-detail="${row.id}">View details</button><a href="/api/scans/${row.id}/report?lang=${language}">PDF report</a><button type="button" data-delete="${row.id}">Delete</button></div><div class="history-detail" id="detail-${row.id}"></div></div>`).join(''):'No scans match your filters.';
  translateStatic();
  $('page-label').textContent=`Page ${historyPage} · ${historyTotal} scans`;$('prev').disabled=historyPage<=1;$('next').disabled=historyPage*20>=historyTotal;
}
function initHistory(){
  $('history-filter').addEventListener('submit',event=>{event.preventDefault();historyPage=1;loadHistory()});
  $('prev').addEventListener('click',()=>{historyPage--;loadHistory()});$('next').addEventListener('click',()=>{historyPage++;loadHistory()});
  $('history-list').addEventListener('click',async event=>{const id=event.target.dataset.detail||event.target.dataset.delete;if(!id)return;if(event.target.dataset.delete){if(!confirm(tr('Delete this scan and its report?')))return;await fetch(`/api/scans/${id}`,{method:'DELETE',headers:{'X-CSRF-Token':csrf}});loadHistory();return;}const data=await(await fetch(`/api/scans/${id}`)).json();$(`detail-${id}`).innerHTML=data.findings.length?data.findings.map(item=>`<div class="finding">${escapeHtml(tr(item.title))}<small>${escapeHtml(item.evidence)}</small></div>`).join(''):tr('No stored findings.');});
  loadHistory();
}
function initAuth(){
  const form=$('auth-form'); if(!form)return;
  const confirmField=$('confirm_password');
  const validate=()=>{if(confirmField)confirmField.setCustomValidity(confirmField.value && confirmField.value!==$('password').value?tr('Passwords do not match.'):'');};
  $('password').addEventListener('input',validate);confirmField?.addEventListener('input',validate);
  form.addEventListener('submit',validate);
  document.querySelectorAll('.password-toggle').forEach(button=>{
    button.setAttribute('aria-label',tr(button.getAttribute('aria-label')));
    button.addEventListener('click',()=>{
      const input=$(button.dataset.target), visible=input.type==='password';input.type=visible?'text':'password';
      button.setAttribute('aria-pressed',String(visible));
      const label=(visible?'Hide ':'Show ')+(input.id==='confirm_password'?'confirm password':'password');button.setAttribute('aria-label',tr(label));
      button.querySelector('svg').innerHTML=visible?'<path d="M3 3l18 18M10.6 6.1A11 11 0 0 1 12 6c6.5 0 10 6 10 6a16 16 0 0 1-3.1 3.7M6.1 6.1C3.4 7.9 2 12 2 12s3.5 6 10 6c1.5 0 2.8-.3 4-.8M10 10a3 3 0 0 0 4 4"/>':'<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>';
    });
  });
}
async function loadModels(){
  const data=await(await fetch('/api/models')).json();
  $('models').innerHTML=data.models?.length?data.models.map(model=>`<h3>${escapeHtml(model.name)} · version ${escapeHtml(model.version)}</h3><p>Purpose: classify English SMS spam. Evaluated ${escapeHtml(model.evaluated_at.slice(0,10))}.</p><div class="model-metrics"><div><small>Accuracy</small><strong>${(model.accuracy*100).toFixed(1)}%</strong></div><div><small>Precision</small><strong>${(model.precision*100).toFixed(1)}%</strong></div><div><small>Recall</small><strong>${(model.recall*100).toFixed(1)}%</strong></div><div><small>F1</small><strong>${(model.f1*100).toFixed(1)}%</strong></div></div><p>False positives: ${model.false_positives} · False negatives: ${model.false_negatives}</p><p class="note">${escapeHtml(model.limitations)}</p>`).join(''):'<h3>No evaluated model available</h3><p>Local rules remain active. No model accuracy is claimed.</p>';
  for(const model of data.models||[]){const matrix=model.confusion_matrix_ham_spam;if(Array.isArray(matrix)&&matrix.length===2) $('models').insertAdjacentHTML('beforeend',`<p>${language==='te'?'గందరగోళ పట్టిక (సరైన హామ్, తప్పుడు స్పామ్, మిస్ అయిన స్పామ్, సరైన స్పామ్)':'Confusion matrix (true ham, false spam, missed spam, true spam)'}: ${matrix.flat().map(escapeHtml).join(' · ')}</p>`);}
  translateStatic();
}
if(page==='dashboard')loadDashboard();else if(page==='history')initHistory();else if(page==='model-performance')loadModels();else if(page==='login'||page==='register')initAuth();else if(scanners[page])initScanner();
