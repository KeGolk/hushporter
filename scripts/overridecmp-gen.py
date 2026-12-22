import json, random, base64, sys
random.seed(int(sys.argv[2]))
names = ['_method','_HttpMethod','$httpMethod','%24httpHeaders','$httpheaders','x-tunneled-method','X-HTTP-Method-Override','x-http-method','X-Method-Override',
 'method','httpMethod','payment_method','a_method','.method','+.method',' .method','[method','%255Fmethod','%5Fmethod','%5fmethod','_method%00x','_meth\\od',
 '_method[]','_method[a]','_method ','_method\u000b','_method\u0085','_method\u00a0',' _method','\u00a0_method','_me%74hod','%25255Fmethod','_\u0000method','_METHOD','method_']
seps = ['&',';','?','=','==','\r\n','\n',' ','\u00a0','\u0085','\u000b','\u0000','\t','+','%','%2','%00','\\','"',"'",'*','*0','*1','{','}','[',']',':',',']
frag = ['name=','name =','name\u000b*0=','name*=','name*0=','name*1*=',"name*=utf-8''",'name="','"','Content-Disposition: form-data; ','--b\r\n','\r\n\r\nDELETE\r\n--b--',
 '{"','":','"_method"','"_method" :','\\u005f','\\u006d','{"a":','[',']','}','DELETE','x','1','\ufeff','\u00e9','\u2028','httpheaders']
cts = ['', 'application/x-www-form-urlencoded','multipart/form-data; boundary=b','application/json','Application/JSON','text/plain','application/json; charset=UTF-8','application/vnd.api+json','text/html']
out = open(sys.argv[3],'w')
fixed = []
def add(q, ct, b): out.write(json.dumps({'q':q,'ct':ct,'b':base64.b64encode(b.encode('utf-8','surrogatepass')).decode()})+'\n')
for n in names:
    for v in ['DELETE','']:
        add(n+'='+v, '', '')
        add('a=1&'+n+'='+v, '', '')
        for ct in cts:
            add('', ct, n+'='+v)
            add('', ct, 'a=1;'+n+'='+v)
            add('', ct, '{"'+n.replace('\\','\\\\').replace('"','\\"')+'":"x"}')
            add('', ct, '--b\r\nContent-Disposition: form-data; name="'+n+'"\r\n\r\nDELETE\r\n--b--')
            add('', ct, '--b\r\nContent-Disposition: form-data; name='+n+'\r\n\r\nDELETE\r\n--b--')
for i in range(int(sys.argv[1])):
    parts = []
    for _ in range(random.randint(1,9)):
        r = random.random()
        parts.append(random.choice(names) if r<0.35 else random.choice(seps) if r<0.7 else random.choice(frag))
    s = ''.join(parts)
    if random.random()<0.3: add(s, '', '')
    else: add('', random.choice(cts), s)
