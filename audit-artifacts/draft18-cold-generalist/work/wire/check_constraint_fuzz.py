import sys, random, itertools, hashlib
sys.dont_write_bytecode = True  # never write .pyc outside the work dir
sys.path.insert(0,'tools')
import seallink_ref as sl
random.seed(7)
STR = ["a","b","ab","ba","aa","abc","bab","0","1","5","05","10","100","18446744073709551615","18446744073709551616","\U0001f512","","a\U0001f512","\U0001f512a"]
ARGS = STR + [True, False, 0, 1, 5, 10, 100, 9007199254740991]
def rand_pred():
    op = random.choice(["eq","in","not_in","prefix","suffix","range","hash_eq"])
    if op == "eq": return {"eq": random.choice(STR+[True,False])}
    if op in ("in","not_in"):
        s = sorted(set(random.sample(STR, random.randint(1,4))), key=sl._utf16_sort_key); return {op: s}
    if op in ("prefix","suffix"): return {op: random.choice([x for x in STR if x])}
    if op == "range":
        a,b = sorted(random.sample([0,1,5,10,100,2**64-1],2)); return {"range":[str(a),str(b)]}
    return {"hash_eq": hashlib.sha256(random.choice(STR).encode()).hexdigest()}
viol=0; narrows=0; trials=0
for _ in range(100000):
    p = rand_pred(); c = rand_pred(); trials+=1
    if not sl.narrows_predicate(c, p): continue
    narrows += 1
    for a in ARGS:
        if sl.match_predicate(c, a) and not sl.match_predicate(p, a):
            viol += 1
            if viol < 5: print('UNSOUND', c, p, repr(a))
print('trials', trials, 'narrowing pairs', narrows, 'violations', viol)
