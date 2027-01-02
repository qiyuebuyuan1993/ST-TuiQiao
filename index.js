// 推敲 · Based on Veridis Rewrite by The-Veridis-Lion. Terms and original links in README.md.
import * as extensions from '../../../extensions.js';
import * as host from '../../../../script.js';

function wandEntry(id, glyph, label, menu) {
    const entry = document.createElement('div');
    entry.id = id;
    entry.className = 'list-group-item flex-container flexGap5 interactable';
    entry.setAttribute('role', 'button');
    entry.setAttribute('aria-haspopup', 'dialog');
    entry.tabIndex = 0;
    const icon = document.createElement('div');
    icon.className = 'fa-solid ' + glyph + ' extensionsMenuExtensionButton';
    icon.setAttribute('aria-hidden', 'true');
    const name = document.createElement('span');
    name.textContent = label;
    entry.append(icon, name);
    entry.addEventListener('keydown', event => {
        if (event.defaultPrevented || (event.key !== 'Enter' && event.key !== ' '))
            return;
        event.preventDefault();
        event.stopPropagation();
        if (!event.repeat && !entry.disabled)
            entry.click();
    });
    if (!menu)
        return entry;
    const gate = id === 'tuiqiao-wand' && menu.querySelector('#tuiqiao-gate');
    const bank = () => menu.querySelector('#data_bank_wand_container');
    function place(slot) {
        if (gate && gate.parentElement === slot)
            gate.before(entry);
        else
            slot.append(entry);
    }
    const slot = bank();
    if (slot)
        place(slot);
    else {
        const native = menu.querySelector('#manageAttachments');
        if (gate && menu.contains(gate))
            gate.before(entry);
        else if (native)
            native.after(entry);
        else
            menu.prepend(entry);
        const pending = new MutationObserver(() => {
            const target = bank();
            if (!menu.contains(entry))
                pending.disconnect();
            else if (target) {
                pending.disconnect();
                place(target);
            }
        });
        pending.observe(menu, { childList: true, subtree: true });
    }
    return entry;
}

function dismissOnBackdrop(dialog, dismiss = () => dialog.close()) {
    let start;
    const reset = () => { start = null; };
    function outside(event) {
        if (!dialog.open || event.target !== dialog)
            return false;
        const rect = dialog.getBoundingClientRect();
        return event.clientX < rect.left || event.clientX >= rect.right ||
            event.clientY < rect.top || event.clientY >= rect.bottom;
    }
    dialog.addEventListener('pointerdown', event => {
        reset();
        if (event.isPrimary && event.button === 0 && outside(event)) {
            start = { id: event.pointerId, x: event.clientX, y: event.clientY };
        }
    }, true);
    function track(event) {
        if (start && (start.id !== event.pointerId || !outside(event)
            || Math.hypot(event.clientX - start.x, event.clientY - start.y) > 10))
            reset();
    }
    dialog.addEventListener('pointermove', track, true);
    dialog.addEventListener('pointerup', event => {
        track(event);
        if (start)
            start.released = true;
    }, true);
    dialog.addEventListener('pointercancel', reset);
    dialog.addEventListener('close', reset);
    dialog.addEventListener('click', event => {
        const ready = start?.released;
        reset();
        if (!ready || event.defaultPrevented || event.button !== 0 || !outside(event))
            return;
        event.preventDefault();
        event.stopPropagation();
        dismiss();
    });
}

export function tuiqiaoRequest(root, url, init) {
    return root.fetch(url, init);
}

const version='0.61.32', digest='cedd4175d490b408feee686952e4c86e441416347fbc6966e193c49157816bdc';
const setting='lexiconMappingAccessV1';
const utf8=new TextEncoder();
const bytes=value=>Uint8Array.from(atob(value),ch=>ch.charCodeAt(0));
const element=(tag,text)=>{
    const el=document.createElement(tag);
    if (text) el.textContent=text;
    return el;
};

async function remember(value) {
    const settings=extensions.extension_settings, before=settings[setting];
    if (value) settings[setting]=value;
    else delete settings[setting];
    try {
        if (typeof host.saveSettings==='function') {
            if (await host.saveSettings()===false) throw Error('save');
        } else host.saveSettingsDebounced();
    } catch (error) {
        if (settings[setting]===(value || undefined)) {
            if (before===undefined) delete settings[setting];
            else settings[setting]=before;
        }
        throw error;
    }
}

async function derive(password) {
    const key=await crypto.subtle.importKey('raw',utf8.encode(password),'PBKDF2',false,['deriveBits']);
    const raw=new Uint8Array(await crypto.subtle.deriveBits({
        name:'PBKDF2',hash:'SHA-256',iterations:600000,salt:bytes('swIPdh1wvbq4Q3dGTedVXg=='),
    },key,256));
    try { return btoa(String.fromCharCode(...raw)); }
    finally { raw.fill(0); }
}

async function decrypt(value) {
    const response=await fetch(new URL('./payload.json?v='+digest,import.meta.url),{cache:'no-store',redirect:'error'});
    if (!response.ok) throw Error('download');
    const data=await response.arrayBuffer();
    const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',data));
    if (Array.from(hash,n=>n.toString(16).padStart(2,'0')).join('')!==digest) throw Error('package');
    const packet=JSON.parse(new TextDecoder().decode(data));
    const raw=bytes(value);
    const base=await crypto.subtle.importKey('raw',raw,'HKDF',false,['deriveKey']);
    raw.fill(0);
    const key=await crypto.subtle.deriveKey({
        name:'HKDF',hash:'SHA-256',salt:bytes(packet.salt),info:utf8.encode('ST-TuiQiao'),
    },base,{name:'AES-GCM',length:256},false,['decrypt']);
    const mode={name:'AES-GCM',iv:bytes(packet.iv),additionalData:utf8.encode('ST-TuiQiao/'+version)};
    let body;
    try { body=await crypto.subtle.decrypt(mode,key,bytes(packet.ciphertext)); }
    catch { throw Error('password'); }
    try {
        const bundle=JSON.parse(new TextDecoder().decode(body));
        if (bundle.version!==version) throw Error('package');
        return bundle;
    } finally { new Uint8Array(body).fill(0); }
}

async function launch(bundle) {
    const urls=[], style=element('style',bundle.css);
    const libURL=new URL('../../../../lib.js',import.meta.url).href;
    const usersURL=new URL('../../../user.js',import.meta.url).href;
    const hostURL=new URL('../../../extensions.js',import.meta.url).href;
    try {
        for (const {refs,chunks} of bundle.list) {
            let source=chunks[0];
            for (const [i,id] of refs.entries()) {
                const path=id===-1 ? hostURL : id===-2 ? usersURL : id===-3 ? libURL : id===-4 ? import.meta.url : id===-5 ? new URL('../../../../script.js',import.meta.url).href : urls[id];
                if (!path) throw Error('package');
                source+=JSON.stringify(path)+chunks[i+1];
            }
            urls.push(URL.createObjectURL(new Blob([source],{type:'text/javascript'})));
        }
        document.head.append(style);
        const main=await import(urls[bundle.entry]);
        main.registerBundleScripts(urls,import.meta.url);
        const dispose=await main.started;
        if (typeof dispose!=='function' || !document.getElementById('tuiqiao-wand')) {
            dispose?.();
            throw Error('startup');
        }
        // The separate matcher worker needs its module graph for future scans.
        // Blob URLs live only in this document and expire when it is unloaded.
    } catch (error) {
        style.remove();
        urls.forEach(url=>URL.revokeObjectURL(url));
        throw error;
    }
}

function deviceControl(failed) {
    const info=document.querySelector('#tuiqiao .tqu-area > :last-child > .tqu-pane:last-child');
    if (!info) return;
    const note=element('small',failed?'自动解锁设置未保存。下次打开请核对。':'');
    info.append(note);
    if (!extensions.extension_settings?.[setting]) return;
    const clear=element('button','取消自动解锁');
    clear.type='button';
    clear.onclick=async()=>{
        if (!confirm('从酒馆设置移除推敲与旧版词汇映射共用的解锁凭据？下次打开需重新输入密码，同步设置后其他设备也会受影响。')) return;
        clear.disabled=true;
        try {
            await remember(null);
            clear.remove();
            note.textContent='已取消自动解锁。下次打开需要密码。';
        } catch {
            clear.disabled=false;
            note.textContent='未能保存，请重试。';
        }
    };
    info.append(clear);
}

function mount(menu) {
    if (document.querySelector('#tuiqiao-gate, #tuiqiao-wand')) return;
    const gate=wandEntry('tuiqiao-gate','fa-lock','推敲 · AI改写',menu);
    gate.setAttribute('aria-controls','tuiqiao-unlock');
    const dialog=element('dialog'), form=element('form'), title=element('h3','解锁推敲');
    dialog.id='tuiqiao-unlock';
    dialog.setAttribute('aria-label','解锁推敲');
    const label=element('label','插件密码'), input=element('input');
    input.type='password';
    input.required=true;
    input.autocomplete='off';
    input.spellcheck=false;
    input.maxLength=1024;
    label.append(input);
    const check=element('input'), option=element('label');
    check.type='checkbox';
    check.checked=true;
    option.append(check,' 在酒馆设置中记住解锁');
    const text=element('small','沿用词汇映射的密码。同步设置与备份也能解锁，请勿公开分享。');
    const message=element('div'), row=element('div');
    message.setAttribute('role','status');
    const close=element('button','取消'), submit=element('button','解锁');
    close.type='button';
    submit.type='submit';
    close.onclick=()=>dialog.close();
    dismissOnBackdrop(dialog,()=>{ if (!submit.disabled) dialog.close(); });
    dialog.onclose=()=>{input.value='';message.textContent='';};
    dialog.oncancel=e=>{if (submit.disabled) e.preventDefault();};
    row.append(close,submit);
    form.append(title,label,option,text,message,row);
    dialog.append(element('style',"#tuiqiao-gate:focus-visible { outline:2px solid currentColor; outline-offset:-2px }\n#tuiqiao-unlock {\n  color-scheme: dark;\n  color: #fffefa;\n  background: #22334c;\n  font: 14px/1.55 system-ui,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;\n  text-shadow: none;\n  border: 1px solid #8888;\n  border-radius: 16px;\n  box-shadow: 0 16px 48px #0005;\n  width: min(22rem, calc(100vw - 24px));\n  max-height: calc(100dvh - 24px);\n  margin: auto;\n  padding: clamp(14px,4vw,22px);\n  box-sizing: border-box;\n  overflow: auto;\n  text-align: left;\n}\n#tuiqiao-unlock::backdrop { background: #090b1277 }\n#tuiqiao-unlock form { display: grid; gap: 12px; min-width: 0 }\n#tuiqiao-unlock h3 { text-align:center; margin: 0 0 4px; color: #ebc584; font-size: 1.18rem }\n#tuiqiao-unlock label { min-width: 0; line-height: 1.6 }\n#tuiqiao-unlock label:has(> input[type=checkbox]) { display:flex; align-items:center; gap:8px }\n#tuiqiao-unlock small { line-height: 1.5; opacity: .88 }\n#tuiqiao-unlock input[type=password] {\n  display: block; width: 100%; min-width: 0; box-sizing: border-box;\n  min-height: 44px; padding: 6px 10px; margin-top: 8px; font-size: 16px;\n  background: #171e2a !important; border: 1px solid #888a !important; border-radius: 8px !important; color: #fffefa !important;\n}\n#tuiqiao-unlock input[type=checkbox] { vertical-align: middle; margin: 0; accent-color: #ebc584; appearance:auto !important; box-shadow:none !important; filter:none !important }\n#tuiqiao-unlock input[type=checkbox]::before, #tuiqiao-unlock input[type=checkbox]::after { content:none !important; display:none !important }\n#tuiqiao-unlock [role=status] { font-size: .9rem; line-height: 1.45 }\n#tuiqiao-unlock [role=status]:empty { display: none }\n#tuiqiao-unlock form > div:last-child { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px }\n#tuiqiao-unlock button { min-height: 44px; padding: 6px 18px; color: inherit; font: inherit; border-radius: 10px; border: 1px solid #8886; background: #8882; cursor: pointer }\n#tuiqiao-unlock button[type=submit] { color: #22334c; background: #ebc584; font-weight: 600 }\n#tuiqiao-unlock button:disabled { opacity: .6; cursor: wait }\n#tuiqiao-unlock :focus-visible { outline: 2px solid currentColor; outline-offset: 2px }\n"),form);
    document.body.append(dialog);
    gate.onclick=()=>{
        if (gate.disabled) return;
        if (!dialog.open) dialog.showModal();
        input.focus();
    };
    async function attempt(saved) {
        if (submit.disabled) return;
        gate.disabled=close.disabled=submit.disabled=input.disabled=check.disabled=true;
        gate.setAttribute('aria-disabled','true');
        message.textContent='正在核对安装包…';
        try {
            if (!globalThis.crypto?.subtle) throw Error('crypto');
            const password=input.value;
            input.value='';
            const value=saved || await derive(password);
            const bundle=await decrypt(value);
            await launch(bundle);
            let failed=false;
            if (!saved && check.checked) {
                try { await remember(value); } catch { failed=true; }
            }
            deviceControl(failed);
            dialog.close();
            dialog.remove();
            gate.remove();
            if (!saved) document.getElementById('tuiqiao-wand')?.click();
        } catch (error) {
            input.value='';
            const msg={
                crypto:'当前环境不支持安全解锁。请用 TT、HTTPS 或本机 localhost 打开酒馆。',
                package:'安装包不完整或版本不匹配。请重新更新并刷新页面。',
                download:'未能下载安装包，请核对网络后重试。',
                password:saved?'自动解锁未成功，请重新输入密码。':'密码不正确，请重试。',
            };
            message.textContent=msg[error.message] || '无法载入推敲，请检查网络和宿主的模块加载权限。';
            gate.disabled=close.disabled=submit.disabled=input.disabled=check.disabled=false;
            gate.removeAttribute('aria-disabled');
            if (dialog.open) input.focus();
        }
    }
    form.onsubmit=e=>{e.preventDefault();void attempt(null);};
    const saved=extensions.extension_settings?.[setting];
    if (typeof saved==='string' && /^[A-Za-z0-9+/]{43}=$/.test(saved)) void attempt(saved);
}
function init() {
    const menu=document.getElementById('extensionsMenu');
    if (menu) return mount(menu);
    const observer=new MutationObserver(()=>{
        const parent=document.getElementById('extensionsMenu');
        if (parent) { observer.disconnect();mount(parent); }
    });
    observer.observe(document.body,{subtree:true,childList:true});
}
if (document.body) init();
else document.addEventListener('DOMContentLoaded',init,{once:true});
