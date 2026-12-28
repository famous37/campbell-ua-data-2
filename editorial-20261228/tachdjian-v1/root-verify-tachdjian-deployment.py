#!/usr/bin/env python3
"""Fail-closed exact scope verifier for owner-approved Tachdjian-only browser publication."""
import argparse, concurrent.futures, gzip, hashlib, json, os, pathlib, time, urllib.parse, urllib.request
P=pathlib.Path
SITE='https://famous37.github.io/campbell-ua-data-2/'
APPROVED='4545f18f45c3f01485038921e70301326b10302798ba13f766d0e328b27d7cfc'
PRE_SOURCE='aa20eb0879c6ee4957056f468a0e670a633dd2cc58715a005241fff70f6b5e4f'
PRE_PATHS='a63686a5af4183175e89027b9b26da25b1e384f9f867359520ca5c9babe6e740'
PRE_BOOK='77e337499f70028f56c3d3b8667a18689159463aa4d53ebfa861b7784ef30943'
PRE_ANCHOR='59a85514106e5257ebff4472e151a2b10cabff6ebdea90538a3adb7ed8f9344f'
def digest(p):
 with p.open('rb') as f:return {'bytes':p.stat().st_size,'sha256':hashlib.file_digest(f,'sha256').hexdigest()}
def canon(z):return hashlib.sha256(json.dumps(z,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def load(p):
 data=p.read_bytes();return json.loads(gzip.decompress(data) if data[:2]==b"\x1f\x8b" else data)
def dump(p,v):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')))
def safe(rel):
 p=pathlib.PurePosixPath(rel);assert not p.is_absolute() and len(p.parts)>0 and all(q not in ('.','..') for q in p.parts) and p.as_posix()==rel,rel
 return rel
def inv(root):
 out={}
 for d,ds,fs in os.walk(root,followlinks=False):
  d=P(d)
  for n in ds:assert not (d/n).is_symlink(),d/n
  for n in fs:
   f=d/n;r=safe(f.relative_to(root).as_posix());assert f.is_file() and not f.is_symlink(),f
   out[r]=digest(f)
 assert out
 return out
def match(a,b):
 issues=[k for k in sorted(set(a)|set(b)) if a.get(k)!=b.get(k)]
 assert not issues,issues[:100]
def split(full):
 return ({k:v for k,v in full.items()if k.startswith('tachdjian/')},{k:v for k,v in full.items()if not k.startswith('tachdjian/')})
def check_prior(dist,paths,bookmap,anchors):
 assert digest(paths)['sha256']==PRE_PATHS and digest(bookmap)['sha256']==PRE_BOOK and digest(anchors)['sha256']==PRE_ANCHOR
 full=inv(dist);book,outside=split(full);wanted=load(paths)
 assert len(wanted)==4021 and len(set(wanted))==4021 and set(full)==set(wanted)
 match(book,load(bookmap));assert len(book)==3646 and sum(v['bytes']for v in book.values())==300381470
 assert len(outside)==375 and all(k.startswith(('_reader_pdfjs/','chunks/','text/'))or k in ('index.html','ready.json','robots.txt')for k in outside)
 assert sum(k.startswith('chunks/')for k in outside)==84 and sum(k.startswith('text/')for k in outside)==84 and sum(k.startswith('_reader_pdfjs/')for k in outside)==204
 keys=load(anchors);assert len(keys)==26 and all(k in outside for k in keys)
 return full,book,outside,{k:outside[k]for k in keys}
def live(I,attempts=6):
 nonce=str(time.time_ns())
 def one(item):
  rel,expect=item;url=SITE+urllib.parse.quote(safe(rel),safe='/')+'?tachdjian_verify='+nonce;error=None
  for n in range(attempts):
   try:
    req=urllib.request.Request(url,headers={'User-Agent':'Tachdjian-release-verifier/1','Cache-Control':'no-cache','Accept-Encoding':'identity'})
    with urllib.request.urlopen(req,timeout=45) as r:
     assert r.geturl().startswith(SITE),r.geturl();h=hashlib.sha256();size=0
     for c in iter(lambda:r.read(1024*1024),b''):h.update(c);size+=len(c)
    if {'bytes':size,'sha256':h.hexdigest()}==expect:return rel,None
    error=f'{size}/{h.hexdigest()} expected {expect}'
   except Exception as e:error=type(e).__name__+' '+str(e)
   time.sleep(min(25,2*(n+1)))
  return rel,error
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as e:bad={k:v for k,v in e.map(one,I.items()) if v}
 assert not bad,json.dumps(bad,ensure_ascii=False)[:5000]
 print('PASS actual public bytes',len(I),flush=True)
def main():
 a=argparse.ArgumentParser();a.add_argument('stage',choices=['pre','post-build','post-live']);a.add_argument('--dist',type=P,default=P('dist'));a.add_argument('--audit',type=P,default=P('audit'));a.add_argument('--prior-paths',type=P);a.add_argument('--prior-book-map',type=P);a.add_argument('--prior-anchors',type=P);a.add_argument('--new-book-map',type=P);a.add_argument('--new-book-sha');a.add_argument('--new-book-size',type=int);n=a.parse_args()
 dist=n.dist.resolve();audit=n.audit.resolve()
 if n.stage=='pre':
  full,book,outside,samples=check_prior(dist,n.prior_paths,n.prior_book_map,n.prior_anchors)
  m=load(dist/'tachdjian/ao/manifest.json');idx=load(dist/'tachdjian/assets-index.json');assert m['source_sha256']==idx['source_sha256']==PRE_SOURCE and len(m['pages'])==idx['pages']==2408
  bookpins={k:book[k]for k in ('tachdjian/ao/manifest.json','tachdjian/ao/index.html','tachdjian/ao/chunks.json','tachdjian/assets-index.json')if k in book}
  dump(audit/'prior-scope-exact.json',{'full_files':len(full),'full_sha256':canon(full),'full_bytes':sum(v['bytes']for v in full.values()),'book_files':len(book),'book_sha256':canon(book),'outside_files':len(outside),'outside_sha256':canon(outside),'outside_bytes':sum(v['bytes']for v in outside.values()),'prior_run':52077640637,'prior_head':'8fc4ab44e34513abfe204e238549de12e4e3c66f','prior_artifact':17963032722})
  dump(audit/'non-tachdjian-inventory-before.json',outside);dump(audit/'tachdjian-inventory-before.json',book);dump(audit/'sibling-live-baseline.json',samples)
  live({**samples,**bookpins})
  print('PASS full exact prior site',len(full),flush=True)
 elif n.stage=='post-build':
  baseline=load(audit/'non-tachdjian-inventory-before.json');full=inv(dist);book,outside=split(full)
  assert len(outside)==375;match(baseline,outside)
  wanted=load(n.new_book_map);assert digest(n.new_book_map)['sha256']==n.new_book_sha;match(book,wanted)
  assert all(k.startswith('tachdjian/') for k in wanted)
  m=load(dist/'tachdjian/ao/manifest.json');c=load(dist/'tachdjian/ao/chunks.json');idx=load(dist/'tachdjian/assets-index.json');r=load(dist/'tachdjian/ready.json')
  assert m['source_sha256']==idx['source_sha256']==r['source_sha256']==APPROVED
  assert len(m['pages'])==idx['pages']==r['pages']==c['pages']==2410
  assert len(m['toc'])==idx['bookmarks']==r['bookmarks']==1718
  assert sum(x['links']for x in m['pages'])==idx['links']==r['links']==18672
  assert idx['internal_links']==18661
  assert len(c['chunks'])==101 and [i for x in c['chunks']for i in range(x['first'],x['last']+1)]==list(range(1,2411))
  assert all(urllib.parse.parse_qs(urllib.parse.urlsplit(x['url']).query).get('rev')==[APPROVED[:12]] for x in c['chunks'])
  total=sum(v['bytes']for v in full.values());bb=sum(v['bytes']for v in book.values())
  assert bb==n.new_book_size and total<1_000_000_000,(bb,total)
  dump(audit/'tachdjian-live-expected.json',book);dump(audit/'non-tachdjian-inventory-after.json',outside)
  dump(audit/'size-after.json',{'book':bb,'outside':sum(v['bytes']for v in outside.values()),'total':total,'files':len(full),'full_sha256':canon(full),'book_sha256':canon(book)})
  print('PASS exact book',len(book),bb,'all 375 siblings exact, site',total,flush=True)
 else:
  expected=load(audit/'tachdjian-live-expected.json');size=load(audit/'size-after.json');samples=load(audit/'sibling-live-baseline.json')
  assert canon(expected)==size['book_sha256'] and size['total']<1_000_000_000
  assert not(set(expected)&set(samples))
  live({**samples,**expected},attempts=8)
  print('PASS published exact all',len(expected),'Tachdjian assets and',len(samples),'sibling anchors; prior/post sibling inventory exact',flush=True)
if __name__=='__main__':main()
