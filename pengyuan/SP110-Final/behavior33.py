"""Learn normal account profiles from observed program and operation prevalence.

No passwords, script text, target names, literal patterns, time, known marker,
role label, trial metadata or ending width are accepted as scoring features.
"""
import math
from collections import Counter

def signature(program,argv):
    """Return a coarse operation from flags and command syntax, ignoring paths."""
    if program not in {'awk','cat','cp','cut','git','grep','head','sha256sum','sort','stat','tail','wc'}:
        return 'other'
    # The lab commands have exactly one final input file (two paths for cp).
    args=argv[:-2] if program=='cp' else argv[:-1]
    if program=='awk':
        expr=args[-1] if args else ''
        if '~' in expr:return 'awk.filter'
        if 'print' in expr and ('+=' in expr or '++' in expr):
            if '!=' in expr or '||' in expr:return 'awk.validate'
            return 'awk.aggregate'
        return 'awk.other'
    if program=='cut':
        fields=args[args.index('-f')+1] if '-f' in args and args.index('-f')+1<len(args) else ''
        return 'cut.multiple' if ',' in fields else 'cut.single'
    if program=='grep':
        return 'grep.count' if '-c' in args else 'grep.locate'
    if program=='stat':
        return 'stat.metadata' if any('%a' in a for a in args) else 'stat.size'
    if program=='wc':
        return 'wc.bytes' if '-c' in args else 'wc.words' if '-w' in args else 'wc.lines'
    if program=='sort':
        return 'sort.numeric' if any(a.startswith('-k') and 'n' in a for a in args) else 'sort.text'
    if program=='cat':return 'cat.numbered' if '-n' in args else 'cat.read'
    if program=='git':return 'git.object' if 'hash-object' in args else 'git.other'
    return program

def tokens(programs,argv,detail):
    if not programs or len(programs)!=len(argv):raise ValueError('Incomplete audit session')
    return [signature(p,a) if detail else p for p,a in zip(programs,argv)]

def fit(training,detail=True):
    """Each operation counts at most once in each normal training session."""
    table={}
    for user,examples in training.items():
        if not examples:raise ValueError('Missing account')
        counts=Counter()
        for programs,argv in examples:
            counts.update(sorted(set(tokens(programs,argv,detail))))
        table[user]=dict(n=len(examples),counts=dict(counts))
    return dict(detail=detail,table=table,span=6,alpha=1.,cap=math.log(12.))

def weights(model,user):
    tables=model['table']
    if user not in tables:raise ValueError('Unknown user')
    def p(t,k):
        return (t['counts'].get(k,0)+model['alpha'])/(t['n']+2*model['alpha'])
    vocab=sorted(set.union(*(set(x['counts']) for x in tables.values())))
    values={}
    for k in vocab:
        own=p(tables[user],k)
        peer=max(p(t,k) for u,t in tables.items() if u!=user)
        # Evidence is one-sided. Omitting a customary program adds no penalty.
        # Shrink rare and commonly shared operations, cap extreme ratios.
        ratio=max(0.,min(1.,math.log(peer/own)/model['cap']))
        values[k]=ratio*math.sqrt(peer)*(1.-own)
    return values

def explain(model,user,programs,argv):
    ops=tokens(programs,argv,model['detail'])
    evidence=weights(model,user)
    best=-1.
    for start in range(max(1,len(ops)-model['span']+1)):
        votes={}
        for j in range(start,min(len(ops),start+model['span'])):
            item=ops[j];prog=programs[j]
            strength=evidence.get(item,0.)
            if strength>0 and (prog not in votes or strength>votes[prog][0]):
                votes[prog]=(strength,j+1,item,prog)
        top=sorted(votes.values(),key=lambda x:(-x[0],x[1]))[:2]
        score=math.fsum(x[0] for x in top)/2
        if score>best:best=score;where=start+1;support=top
    return dict(score=best,start=where,end=min(len(programs),where+model['span']-1),votes=support,operations=ops)

def score(model,user,programs,argv):
    return explain(model,user,programs,argv)['score']
