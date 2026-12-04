#!/usr/bin/env python3
"""Where does every algorithm's upstream code come from, and how much can we trust the source?

Reads docs/algo.generated.json (each crate's `upstream`), asks GitHub (via the `gh` CLI) and crates.io for public
facts (stars, forks, last push, archived, license, downloads), and writes one self-contained, sortable HTML page:
docs/upstream_sources.html. Network facts are cached in target/upstream_sources_cache.json (delete it to refresh).

Usage: python tools/upstream_sources.py [--offline]
Only public repository and crate names are sent; nothing about the user or this project.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, 'target', 'upstream_sources_cache.json')
OUT = os.path.join(ROOT, 'docs', 'upstream_sources.html')
OFFLINE = '--offline' in sys.argv

# Provenance of archive downloads that have no stars: who publishes them.
HOSTS = {
    'bench.cr.yp.to': ('SUPERCOP (D. J. Bernstein, T. Lange)', 'benchmark suite of cryptographic submissions'),
    'csrc.nist.gov': ('NIST', 'official competition submission package'),
    'www.ecrypt.eu.org': ('ECRYPT (eSTREAM)', 'official competition archive'),
    'password-hashing.net': ('Password Hashing Competition', 'official competition archive'),
    'web.archive.org': ('Internet Archive copy', 'archived copy of an original page; see original URL'),
    'ftp.nic.funet.fi': ('funet.fi mirror', 'old crypto software archive'),
    'burtleburtle.net': ('Bob Jenkins', 'author site'),
    'drive.google.com': ('Google Drive file', 'no repository; weakest provenance'),
    'www.sony.co.jp': ('Sony (vendor)', 'vendor site'),
    'gitlab.com': ('GitLab', 'repository host'),
    'codeberg.org': ('Codeberg', 'repository host'),
}


def load_cache():
    try:
        return json.load(open(CACHE, encoding='utf-8'))
    except Exception:
        return {'github': {}, 'crates': {}}


def gh_facts(repos, cache):
    """repos: set of (owner, name). One GraphQL call per 25 repositories."""
    todo = [r for r in sorted(repos) if f'{r[0]}/{r[1]}' not in cache['github']]
    for i in range(0, len(todo), 25):
        part = todo[i:i + 25]
        q = '{' + ' '.join(
            f'r{j}: repository(owner: "{o}", name: "{n}") {{ stargazerCount forkCount pushedAt createdAt isArchived '
            f'isFork licenseInfo {{ spdxId }} owner {{ __typename }} description }}' for j, (o, n) in enumerate(part)) + '}'
        p = subprocess.run(['gh', 'api', 'graphql', '-f', f'query={q}'], capture_output=True, text=True, encoding='utf-8')
        data = {}
        try:
            data = json.loads(p.stdout).get('data') or {}
        except Exception:
            pass
        for j, (o, n) in enumerate(part):
            r = data.get(f'r{j}')
            cache['github'][f'{o}/{n}'] = (
                {'stars': r['stargazerCount'], 'forks': r['forkCount'], 'pushed': (r['pushedAt'] or '')[:10],
                 'created': (r['createdAt'] or '')[:10], 'archived': r['isArchived'], 'fork': r['isFork'],
                 'license': (r['licenseInfo'] or {}).get('spdxId') or '', 'owner_type': r['owner']['__typename'],
                 'desc': (r['description'] or '')[:140]} if r else {'missing': True})
    return cache


def crate_facts(names, cache):
    for n in sorted(names):
        if n in cache['crates']:
            continue
        url = 'https://crates.io/api/v1/crates/' + urllib.parse.quote(n)
        req = urllib.request.Request(url, headers={'User-Agent': 'upstream-sources-report'})
        try:
            with urllib.request.urlopen(req, timeout=30) as f:
                c = json.load(f)['crate']
            cache['crates'][n] = {'downloads': c['downloads'], 'recent': c.get('recent_downloads') or 0,
                                  'repo': c.get('repository') or '', 'updated': (c.get('updated_at') or '')[:10],
                                  'created': (c.get('created_at') or '')[:10]}
        except Exception as e:
            cache['crates'][n] = {'missing': True, 'err': str(e)[:60]}
        time.sleep(1.1)  # crates.io asks for at most one request per second
    return cache


def main():
    algos = json.load(open(os.path.join(ROOT, 'docs', 'algo.generated.json'), encoding='utf-8'))['algorithms']
    cache = load_cache()
    ghrepos, crates = set(), set()
    for a in algos:
        u = a['upstream']
        m = re.match(r'https?://github\.com/([^/]+)/([^/#?]+)', u.get('repo') or '')
        if m:
            ghrepos.add((m.group(1), m.group(2).removesuffix('.git')))
        if u.get('crate'):
            crates.add(u['crate'])
    if not OFFLINE:
        gh_facts(ghrepos, cache)
        crate_facts(crates, cache)
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        json.dump(cache, open(CACHE, 'w', encoding='utf-8'))

    rows = []
    for a in algos:
        u = a['upstream']
        kind, src, stars, forks, pushed, archived, note, prov = '', '', None, None, '', '', '', ''
        m = re.match(r'https?://github\.com/([^/]+)/([^/#?]+)', u.get('repo') or '')
        if m:
            key = f'{m.group(1)}/{m.group(2).removesuffix(".git")}'
            f = cache['github'].get(key, {})
            kind, src, prov = 'git (GitHub)', key, 'public repository, pinned commit ' + (u.get('commit') or '')[:10]
            if f and not f.get('missing'):
                stars, forks, pushed = f['stars'], f['forks'], f['pushed']
                archived = 'yes' if f['archived'] else ''
                note = f['desc']
                if f['fork']:
                    prov += '; FORK'
            else:
                note = 'repository not found (moved, renamed or deleted)'
        elif u.get('crate'):
            f = cache['crates'].get(u['crate'], {})
            kind, src, prov = 'Rust crate (crates.io)', f"{u['crate']} {u.get('version', '')}", 'crates.io release, pinned version'
            if f and not f.get('missing'):
                stars, pushed = f['downloads'], f['updated']
                note = 'stars column = total downloads; repo ' + (f['repo'] or '-')
        else:
            url = u.get('url') or u.get('repo') or ''
            hm = re.match(r'https?://([^/]+)/', url)
            host = hm.group(1) if hm else '?'
            who, why = HOSTS.get(host, (host, 'archive download'))
            kind, src, prov = 'archive (sha256 pinned)', who, why
            note = url if host != 'web.archive.org' else urllib.parse.unquote(url.split('/http', 1)[-1])[:140]
        rows.append({'id': a['id'], 'family': a['family'], 'cat': a['category'], 'tier': a['tier'], 'kind': kind, 'src': src,
                     'stars': stars, 'forks': forks, 'pushed': pushed, 'archived': archived, 'lic': u.get('license') or '',
                     'prov': prov, 'note': note})
    html = TEMPLATE.replace('__DATA__', json.dumps(rows, separators=(',', ':')))
    open(OUT, 'w', encoding='utf-8').write(html)
    print('crates', len(rows), '| github repos', len(ghrepos), '| rust crates', len(crates), '->', OUT)


TEMPLATE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NextSSL upstream sources</title>
<style>
:root{--bg:#fff;--fg:#1a1a1a;--mut:#666;--line:#ddd;--head:#f3f3f3;--acc:#0b5fff}
@media(prefers-color-scheme:dark){:root{--bg:#161616;--fg:#e8e8e8;--mut:#9a9a9a;--line:#333;--head:#222;--acc:#6aa0ff}}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.4 system-ui,sans-serif}
header{padding:12px 16px;border-bottom:1px solid var(--line)}h1{font-size:18px;margin:0 0 6px}
.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
input,select,button{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:5px 8px;font:inherit}
button.on{background:var(--acc);color:#fff;border-color:var(--acc)}
.sum{color:var(--mut);margin-top:6px}
.wrap{overflow:auto;max-height:calc(100vh - 150px)}
table{border-collapse:collapse;width:100%}th,td{padding:4px 8px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:var(--head);cursor:pointer;user-select:none}th:hover{color:var(--acc)}
td.n{text-align:right}td.w{white-space:normal;min-width:260px;color:var(--mut)}
.badge{padding:1px 6px;border-radius:9px;background:var(--head);border:1px solid var(--line)}
</style></head><body>
<header><h1>Where each algorithm's upstream code comes from</h1>
<div class="bar"><button id="v1" class="on">By source</button><button id="v2">By crate</button>
<input id="q" placeholder="search id, family, source, note" size="34">
<select id="fk"><option value="">all kinds</option></select><select id="fc"><option value="">all categories</option></select>
<select id="ft"><option value="">all tiers</option></select></div>
<div class="sum" id="sum"></div></header>
<div class="wrap"><table><thead id="th"></thead><tbody id="tb"></tbody></table></div>
<script>
const D=__DATA__;
let view=1,sk='n',sd=-1;
const $=i=>document.getElementById(i);
function uniq(a){return [...new Set(a)].sort()}
for(const [id,k] of [['fk','kind'],['fc','cat'],['ft','tier']])for(const v of uniq(D.map(r=>r[k])))$(id).add(new Option(v,v));
function bySource(rows){const m=new Map();
 for(const r of rows){const k=r.kind+'|'+r.src;let g=m.get(k);
  if(!g){g={kind:r.kind,src:r.src,stars:r.stars,forks:r.forks,pushed:r.pushed,archived:r.archived,prov:r.prov,note:r.note,n:0,fam:new Set(),cat:new Set(),unv:0};m.set(k,g)}
  g.n++;g.fam.add(r.family);g.cat.add(r.cat);if(r.tier==='unverified')g.unv++}
 return [...m.values()].map(g=>({...g,fams:g.fam.size,fam:[...g.fam].sort().slice(0,6).join(', ')+(g.fam.size>6?' …':''),cat:[...g.cat].sort().join(', ')}))}
const C1=[['src','Source'],['kind','Kind'],['stars','Stars / downloads'],['forks','Forks'],['pushed','Last push'],['archived','Archived'],['n','Crates'],['fams','Families'],['unv','Unverified'],['cat','Categories'],['fam','Some families'],['prov','Provenance'],['note','Note']];
const C2=[['id','Crate'],['family','Family'],['cat','Category'],['tier','Tier'],['src','Source'],['kind','Kind'],['stars','Stars / downloads'],['forks','Forks'],['pushed','Last push'],['archived','Archived'],['lic','License'],['note','Note']];
const NUM=new Set(['stars','forks','n','fams','unv']);
function render(){
 const q=$('q').value.toLowerCase(),fk=$('fk').value,fc=$('fc').value,ft=$('ft').value;
 let rows=D.filter(r=>(!fk||r.kind===fk)&&(!fc||r.cat===fc)&&(!ft||r.tier===ft)&&(!q||(r.id+' '+r.family+' '+r.src+' '+r.note).toLowerCase().includes(q)));
 const cols=view===1?C1:C2;if(view===1)rows=bySource(rows);
 rows.sort((a,b)=>{let x=a[sk],y=b[sk];if(x==null||x==='')x=NUM.has(sk)?-1:'';if(y==null||y==='')y=NUM.has(sk)?-1:'';
  return (typeof x==='number'&&typeof y==='number'?x-y:String(x).localeCompare(String(y),undefined,{numeric:true}))*sd});
 $('th').innerHTML='<tr>'+cols.map(([k,t])=>`<th data-k="${k}">${t}${k===sk?(sd>0?' ▲':' ▼'):''}</th>`).join('')+'</tr>';
 $('tb').innerHTML=rows.map(r=>'<tr>'+cols.map(([k])=>{const v=r[k];const s=v==null?'':String(v).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
  return `<td class="${NUM.has(k)?'n':k==='note'||k==='prov'?'w':''}">${NUM.has(k)&&v!=null&&v!==''?Number(v).toLocaleString():s}</td>`}).join('')+'</tr>').join('');
 const g=rows.filter(r=>view===1?r.kind==='git (GitHub)':r.kind==='git (GitHub)').length;
 $('sum').textContent=(view===1?rows.length+' sources':rows.length+' crates')+(view===1?'':'')+' — total crates in data: '+D.length;
 for(const th of document.querySelectorAll('th'))th.onclick=()=>{const k=th.dataset.k;sd=k===sk?-sd:(NUM.has(k)?-1:1);sk=k;render()}}
$('v1').onclick=()=>{view=1;sk='n';sd=-1;$('v1').className='on';$('v2').className='';render()};
$('v2').onclick=()=>{view=2;sk='id';sd=1;$('v2').className='on';$('v1').className='';render()};
for(const i of ['q','fk','fc','ft'])$(i).oninput=render;
render();
</script></body></html>
'''

if __name__ == '__main__':
    main()
