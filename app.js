const toggle=document.getElementById('menuToggle');
const nav=document.getElementById('mainNav');
toggle?.addEventListener('click',()=>{const open=nav.classList.toggle('open');toggle.setAttribute('aria-expanded',String(open));toggle.setAttribute('aria-label',open?'Close navigation':'Open navigation')});
nav?.querySelectorAll('a').forEach(link=>link.addEventListener('click',()=>{nav.classList.remove('open');toggle?.setAttribute('aria-expanded','false')}));
const year=document.getElementById('year');if(year)year.textContent=new Date().getFullYear();
document.querySelectorAll('.tab').forEach(tab=>tab.addEventListener('click',()=>{document.querySelectorAll('.tab').forEach(item=>{item.classList.remove('active');item.setAttribute('aria-selected','false')});document.querySelectorAll('.dashboard-panel').forEach(panel=>panel.classList.remove('active'));tab.classList.add('active');tab.setAttribute('aria-selected','true');document.querySelector(`[data-panel="${tab.dataset.dashboard}"]`)?.classList.add('active')}));
