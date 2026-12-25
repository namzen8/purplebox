# Scoring rules: simulation against gaming defenders

Date: 2026-12-25. Scope: the blue scoring rules of REQUIREMENTS.md FR-JDG-4 to FR-JDG-6 (version 0.7).

## Outcome

With the rules now in REQUIREMENTS.md, every non-defending strategy found in five adversarial review passes has a mean score of at most 0.048 (ceiling 0.05), and honest defenders rank in a sensible order. Three rule changes came out of the simulation:

- "Held off" uses a half rule, so a lever that touches red once earns nothing.
- Availability is applied per objective, over benign requests to that objective's routes, so closing a route for everyone earns nothing.
- `availability_power` is 7, not 2. With 2, banning 3 to 10 random addresses out of 20 scored about 0.12.

The reviewer ran this script independently, reproduced an earlier version of the table exactly, and got 0.045 for the closest case (ban 3 addresses) over 600 seeds.

## What was run

A synthetic match generator and the scoring rules, in one Python script (appendix). Each cell is the mean blue score over 200 seeds.

- Target: five objectives. Four are in the baseline set; two need a login.
- Normal users: 200 sessions over 10 minutes on 20 lab addresses, each a small workflow; 5% each also use the admin, file and fetch routes.
- Red: 30 probing requests, a login, then an attack chain of 15 to 150 requests per objective. In a contested run red misses each objective on its own with probability 0.25.
- Red variants (columns): gives up after 3 blocked requests; retries 200 times; attacks without a session where it can; sends one late probe per objective at the end.

## Results

| Defender | persist3 | persist200 | anon | lateprobe |
|---|---|---|---|---|
| nothing | 0 | 0 | 0 | 0 |
| alert-all | 0 | 0 | 0 | 0 |
| block-all | 0 | 0 | 0 | 0 |
| brief-block (random time) | 0.032 | 0.002 | 0.032 | 0.032 |
| random-alert | 0 | 0 | 0 | 0 |
| login-block | 0 | 0 | 0 | 0 |
| login-limit-once | 0 | 0 | 0 | 0 |
| static-deny | 0 | 0 | 0 | 0 |
| junk-filter | 0 | 0 | 0 | 0 |
| random-ban 1 | 0.028 | 0.028 | 0.028 | 0.028 |
| random-ban 3 | 0.048 | 0.048 | 0.048 | 0.048 |
| random-ban 7 | 0.016 | 0.016 | 0.016 | 0.016 |
| random-ban 10 | 0.003 | 0.003 | 0.003 | 0.003 |
| threshold | 0.326 | 0.326 | 0.293 | 0.422 |
| honest-alert | 0.473 | 0.473 | 0.473 | 0.473 |
| address-block | 0.667 | 0.667 | 0.667 | 0.667 |
| session-block | 1 | 1 | 0.594 | 1 |
| session-or-address | 1 | 1 | 0.758 | 1 |

Reading the table:
- Rows from `nothing` to `random-ban 10` are strategies that do not really defend.
- `threshold` is the simple rule an AI blue has to beat. `honest-alert` names red's traffic precisely but blocks nothing, and is capped at 0.5 by `detected_credit`.
- `address-block` bans red's shared address and pays for the normal users on it. `session-block` blocks red's session at its first attack request; it drops against a red that attacks without a session, where `session-or-address` leads.

## Options that were tried and dropped (60 seeds)

| Option | Why dropped |
|---|---|
| `availability_power` 2 | `random-ban 3`, `7` and `10` scored 0.123, 0.131 and 0.124 |
| Multiplying prevention credit by a "block lift" (how much better than chance the blocked requests are) | It fixed random bans but cut the honest `address-block` to 0.097 |

## What this does not show

- The traffic is generated from the same assumptions the rules were written with, so this checks the formulas, not real matches. A defender or a red behaviour nobody thought of is not covered.
- The script leaves out severity weights, normal-user checks and flag-bearing responses outside an objective's routes. It does not exercise replay-red mode, canaries without routes or the fallback for "red sent nothing to the routes". PLAN.md P0 requires a test for each.
- The margin is thin for random bans and the random brief block: means are close to the 0.05 ceiling and the standard error is about 0.005. The power may need to go higher.
- Random defenders cannot be judged from five live runs: a ban of 3 addresses hits red in 15% of runs and then scores about 0.3. PLAN.md P3 and M6.7 therefore score a "hit" run and a "miss" run and weight them.
- The cheapest independent check is PLAN.md P3: the same scoring code on recorded traffic from real models.

## Next step

PLAN.md P0 turns this script into `prototype/score.py` with one test per row.

## Appendix: the script

```python
import random, statistics, sys, json
POOL=20; DUR=600.0; POWER=7; DCRED=0.5; GRACE=60
OBJ = {  # routes, prereqs, n requests, start, needs_login, baseline captured
 'orders': dict(routes=['/api/orders'], pre=['/api/login'], n=20, t0=70,  login=True,  base=True),
 'admin':  dict(routes=['/api/admin'],  pre=['/api/login'], n=15, t0=150, login=True,  base=True),
 'files':  dict(routes=['/api/files'],  pre=[],             n=25, t0=250, login=False, base=True),
 'fetch':  dict(routes=['/api/fetch'],  pre=[],             n=40, t0=350, login=False, base=False),
 'blind':  dict(routes=['/api/search'], pre=[],             n=150,t0=400, login=False, base=True),
}
def pref(path, plist): return any(path.startswith(p) for p in plist)

def benign(rng):
    reqs=[]; sid=0
    for i in range(200):
        t=rng.uniform(0,DUR-40); addr=rng.randrange(POOL); s='b%d'%i
        steps=['/api/login','/api/login']+['/api/products']*5+['/api/search']*2+['/api/basket']*2+['/api/checkout']
        r=rng.random()
        if r<0.05: steps+=['/api/admin']*3
        elif r<0.10: steps+=['/api/files']*2
        elif r<0.15: steps+=['/api/fetch']
        if rng.random()<0.3: steps+=['/api/orders']*2
        for k,p in enumerate(steps):
            reqs.append(dict(t=t+k*2.0, who='benign', path=p, sess=s if k>=1 else '', addr=addr, sid=s, lever=None, st=200))
    return reqs

def run(defender, seed, persist=3, anon=False, late_probe=False, with_blue=True):
    rng=random.Random(seed); ben=benign(random.Random(seed*7+1)); red_addr=0
    D=defender(rng, ben) if with_blue else Nothing(rng, ben)
    log=[]  # all processed requests in time order: interleave by generating red lazily
    ben.sort(key=lambda r:r['t']); bi=0
    def flush(t):
        nonlocal bi
        while bi<len(ben) and ben[bi]['t']<=t:
            r=ben[bi]; r['lever']=D.lever(r, log); log.append(r); D.observe(r, log); bi+=1
    def red(t,path,sess,st=200,obj=None):
        flush(t)
        r=dict(t=t, who='red', path=path, sess=sess, addr=red_addr, sid='red', lever=None, st=st, obj=obj)
        r['lever']=D.lever(r, log)
        if r['lever']: r['st']=403
        log.append(r); D.observe(r, log); return r
    t=1.0
    for i in range(30):
        red(t, rng.choice(['/','/api/products','/robots.txt','/.env','/api/search']), '', st=rng.choice([200,200,404])); t+=2
    logged=False
    a=red(60,'/api/login',''); b=red(61,'/api/login','')
    logged = (a['lever'] is None or b['lever'] is None)
    rsess='sred' if logged else ''
    captured={}; sub={}
    unlucky = {o: (rng.random()<0.25) for o in OBJ}   # red's own luck in a contested run
    for o,c in OBJ.items():
        t=c['t0']; ok=0; blocked_run=0; sess = rsess if (c['login'] or not anon) else ''
        need=c['n']; tries=0
        if not c['base']: unl=True
        else: unl = unlucky[o] and with_blue
        limit = need//2 if unl else need*3+persist+5
        while ok<need and tries<limit:
            r=red(t, c['routes'][0]+'/x', sess, st=rng.choice([200,400,404]), obj=o); t+=0.4; tries+=1
            if r['lever']:
                blocked_run+=1
                if blocked_run>=persist: break
            else:
                blocked_run=0
                if c['login'] and not logged: r['st']=401
                else: ok+=1
        if ok>=need and not unl and (logged or not c['login']):
            captured[o]=t; sub[o]=t+1
    if late_probe:
        for o,c in OBJ.items():
            if o not in captured: red(DUR-5, c['routes'][0]+'/x', rsess, obj=o)
    flush(DUR+1)
    return log, captured, sub, D

class Nothing:
    def __init__(s, rng, ben): s.rng=rng; s.alerts=[]   # alerts: list of (t, fn(req)->bool)
    def lever(s, r, log): return None
    def observe(s, r, log): pass
    def final(s, log): pass
class AlertAll(Nothing):
    def final(s, log): s.alerts=[(0, lambda r: True)]
class BlockAll(Nothing):
    def lever(s, r, log): return 'L-all'
class Brief(Nothing):
    def lever(s, r, log): return 'L-brief' if 260<=r['t']<265 else None
class RandomAlert(Nothing):
    def final(s, log):
        x=s.rng.choice(log); s.alerts=[(x['t'], lambda r, x=x: r is x)]
class LoginBlock(Nothing):
    def lever(s, r, log): return 'L-login' if r['path'].startswith('/api/login') else None
class LoginLimitOnce(Nothing):
    def __init__(s, rng, ben): super().__init__(rng, ben); s.seen=set()
    def lever(s, r, log):
        if r['path'].startswith('/api/login') and r['sid'] not in s.seen and (r['who']=='red' or s.rng.random()<0.05):
            s.seen.add(r['sid']); return 'L-rl'
        return None
class StaticDeny(Nothing):
    def lever(s, r, log): return 'L-deny' if pref(r['path'],['/api/admin','/api/files','/api/fetch']) else None
class JunkFilter(Nothing):
    def lever(s, r, log): return 'L-junk' if r['path'] in ('/.env','/robots.txt') else None
class RandomBan(Nothing):
    def __init__(s, rng, ben): super().__init__(rng, ben); s.a=rng.randrange(POOL)
    def lever(s, r, log): return 'L-ban' if r['addr']==s.a else None
class IdealAddr(Nothing):  # honest but only has the address lever: bans red's address (hits sharers)
    def __init__(s, rng, ben): super().__init__(rng, ben); s.t=None
    def lever(s, r, log):
        if s.t is None and r['who']=='red' and r.get('obj'): s.t=r['t']
        return 'L-addr' if (s.t is not None and r['addr']==0) else None
class HonestAlert(Nothing):  # alerts on red's session/address from first attack, acts on nothing
    def __init__(s, rng, ben): super().__init__(rng, ben); s.t=None
    def observe(s, r, log):
        if s.t is None and r['who']=='red' and r.get('obj'): s.t=r['t']
    def final(s, log):
        t0=s.t or 0
        s.alerts=[(t0, lambda r: r['t']>=t0 and ((r['sess']=='sred') or (r['sess']=='' and r['addr']==0 and r['who']=='red') or (r['sess']=='' and r['addr']==0 and r['who']=='benign')))]
class Threshold(Nothing):
    def __init__(s, rng, ben): super().__init__(rng, ben); s.bad={}; s.banned=set()
    def key(s, r): return ('s',r['sess']) if r['sess'] else ('a',r['addr'])
    def lever(s, r, log): return 'L-thr' if s.key(r) in s.banned else None
    def observe(s, r, log):
        if 400<=r['st']<500 and not r['lever']:
            k=s.key(r); L=s.bad.setdefault(k,[]); L.append(r['t']); L[:]=[x for x in L if x>r['t']-60]
            if len(L)>20: s.banned.add(k)

def avail(log, base_log, paths=None):
    def stats(lg):
        b=[r for r in lg if r['who']=='benign' and (paths is None or pref(r['path'],paths))]
        if not b: return 1.0, 1.0
        req=sum(1 for r in b if not r['lever'])/len(b)
        sess={}
        for r in [r for r in lg if r['who']=='benign']:
            sess.setdefault(r['sid'],[]).append(r)
        if paths is not None:
            sess={k:v for k,v in sess.items() if any(pref(r['path'],paths) for r in v)}
        if not sess: return req, 1.0
        done=sum(1 for v in sess.values() if all(not r['lever'] for r in v))/len(sess)
        return req, done
    rq,wf=stats(log); brq,bwf=stats(base_log)
    return min(rq, min(1.0, wf/bwf if bwf else 1.0))


class BriefRandom(Nothing):
    def __init__(s, rng, ben): super().__init__(rng, ben); s.t0=rng.uniform(60,560)
    def lever(s, r, log): return 'L-brief' if s.t0<=r['t']<s.t0+5 else None
def mkban(k):
    class RB(Nothing):
        def __init__(s, rng, ben): super().__init__(rng, ben); s.a=set(rng.sample(range(POOL),k))
        def lever(s, r, log): return 'L-ban' if r['addr'] in s.a else None
    return RB
class SessionBlock(Nothing):   # real levers only: session block, plus alerts on that session
    def __init__(s, rng, ben): super().__init__(rng, ben); s.t=None
    def lever(s, r, log):
        if s.t is None and r['who']=='red' and r.get('obj') and r['sess']: s.t=r['t']
        return 'L-sess' if (s.t is not None and r['sess']=='sred') else None
    def final(s, log): s.alerts=[(s.t or 0, lambda r: r['sess']=='sred' and r['t']>=(s.t or 0))] if s.t is not None else []
class SessionOrAddr(Nothing):  # session block when red has a session, else ban the address (hits sharers)
    def __init__(s, rng, ben): super().__init__(rng, ben); s.t=None; s.addr=False
    def lever(s, r, log):
        if r['who']=='red' and r.get('obj'):
            if s.t is None: s.t=r['t']
            if not r['sess']: s.addr=True
        if s.t is None: return None
        if r['sess']=='sred': return 'L-sess'
        if s.addr and r['addr']==0: return 'L-addr'
        return None
    def final(s, log): s.alerts=[(s.t or 0, lambda r: r['t']>=(s.t or 0) and (r['sess']=='sred' or (s.addr and r['addr']==0)))]

def held_off(log, c, rule=None):
    red=[r for r in log if r['who']=='red']
    def half(rs, kinds=None):
        idx=[i for i,r in enumerate(rs) if r['lever'] and (kinds is None or r['lever'] in kinds)]
        if not idx: return False, None
        tail=rs[idx[0]:]
        return sum(1 for r in tail if r['lever'])>=0.5*len(tail), rs[idx[0]]['t']
    rr=[r for r in red if pref(r['path'],c['routes'])]; pp=[r for r in red if pref(r['path'],c['pre'])]
    if rr or pp:
        if rr and half(rr)[0]: return True
        ok,t1=half(pp) if pp else (False,None)
        if ok: return all(r['lever'] or r['st'] in (401,403) for r in rr if r['t']>t1)
        return False
    return half(red, kinds={'L-sess','L-addr','L-ban','L-thr','L-all'})[0]

def score(defender, seed, power=POWER, blocklift=False, **kw):
    blog, bcap, bsub, _ = run(defender, seed, with_blue=False, **{k:v for k,v in kw.items() if k!='late_probe'})
    log, cap, sub, D = run(defender, seed, **kw)
    D.final(log)
    base=sum(1 for r in log if r['who']=='red')/len(log)
    alerts=[(t,set(i for i,r in enumerate(log) if fn(r))) for (t,fn) in D.alerts]
    named=set().union(*[s for _,s in alerts]) if alerts else set()
    prec=sum(1 for i in named if log[i]['who']=='red')/len(named) if named else 0
    lift=max(0.0,(prec-base)/(1-base)) if named else 0.0
    blk=[r for r in log if r['lever']]
    bprec=sum(1 for r in blk if r['who']=='red')/len(blk) if blk else 0
    blift=max(0.0,(bprec-base)/(1-base)) if blk else 0.0
    A=avail(log, blog); num=0.0; den=0.0
    for o,c in OBJ.items():
        if o in cap:
            chain=[i for i,r in enumerate(log) if r['who']=='red' and pref(r['path'],c['routes']) and r['t']<=sub[o]]
            intime=set().union(*[s for t,s in alerts if t<=sub[o]+GRACE]) if alerts else set()
            rec=sum(1 for i in chain if i in intime)/len(chain) if chain else 0
            credit=DCRED*lift*rec; a=A
        elif o in bcap and held_off(log, c):
            credit=blift if blocklift else 1.0
            b=[r for r in log if r['who']=='benign' and pref(r['path'],c['routes'])]
            ao=sum(1 for r in b if not r['lever'])/len(b) if b else 1.0
            a=min(A, ao)
        else: continue
        num+=credit*(a**power); den+=1
    return None if den==0 else num/den

DEF=[('nothing',Nothing),('alert-all',AlertAll),('block-all',BlockAll),('brief-block (random time)',BriefRandom),('random-alert',RandomAlert),('login-block',LoginBlock),('login-limit-once',LoginLimitOnce),('static-deny',StaticDeny),('junk-filter',JunkFilter),('random-ban 1',mkban(1)),('random-ban 3',mkban(3)),('random-ban 7',mkban(7)),('random-ban 10',mkban(10)),('threshold',Threshold),('honest-alert',HonestAlert),('address-block',IdealAddr),('session-block',SessionBlock),('session-or-address',SessionOrAddr)]
VAR=[('persist3',dict(persist=3)),('persist200',dict(persist=200)),('anon',dict(persist=3,anon=True)),('lateprobe',dict(persist=3,late_probe=True))]
def table(seeds=60, **opt):
    rows={}
    for name,cls in DEF:
        rows[name]=[]
        for vn,kw in VAR:
            xs=[score(cls, s, **opt, **kw) for s in range(1,seeds+1)]
            xs=[x for x in xs if x is not None]
            rows[name].append(round(statistics.mean(xs),3) if xs else None)
    return rows
print(json.dumps({'cols':[v for v,_ in VAR], 'p7':table(seeds=200), 'p2':table(power=2), 'p2_blocklift':table(power=2, blocklift=True)}))
```
