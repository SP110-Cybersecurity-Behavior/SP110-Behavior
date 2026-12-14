"""Follow-up candidate: structural operation groups and local missing evidence.

Fit on the already locked development set. Check only on new VM tasks.
"""
from collections import Counter
import math,re
from behavior33 import signature
def operation(p,a):
    coarse=signature(p,a)
    flags=a[:-1]
    if p=='cut' and '-f' in flags:
        index=flags.index('-f')+1
        if index<len(flags) and re.fullmatch(r'[1-9](,[1-9])*',flags[index]):
            return 'cut.fields.'+flags[index]
    if p=='sort':
        key=next((re.match(r'^-k([1-9])',x) for x in flags if x.startswith('-k')),None)
        if key:return coarse+'.'+key[1]
    if p=='grep' and '-c' in flags:return coarse+('.pattern' if any('[' in x for x in flags) else '.literal')
    if p=='head' and '-n' in flags and '1' in flags:return 'head.first'
    return coarse
def encode(p,a):return [operation(i,j) for i,j in zip(p,a,strict=True)]
def fit(train):
    refs={}
    for user,rows in train.items():
        counts=Counter()
        for p,a in rows:counts.update(sorted(set(encode(p,a))))
        refs[user]=dict(n=len(rows),counts=dict(counts))
    return dict(table=refs,span=6)
def score(model,user,p,a):
    ops=encode(p,a);t=model['table']
    hits=[]
    for op in ops:
        freq={u:(v['counts'].get(op,0)+1)/(v['n']+2) for u,v in t.items()}
        own=freq[user]
        peer=max(x for k,x in freq.items() if k!=user)
        # Keep weak generic actions from dominating a single highly specific change.
        hits.append(max(0.,math.log(peer/own))*math.sqrt(peer/(peer+.10))*(1-own))
    best=0.
    for start in range(max(1,len(ops)-model['span']+1)):
        local={}
        for j in range(start,min(len(ops),start+model['span'])):
            local[p[j]]=max(local.get(p[j],0.),hits[j])
        first,second=(sorted(local.values(),reverse=True)+[0.,0.])[:2]
        best=max(best,first+.5*second)
    return best
