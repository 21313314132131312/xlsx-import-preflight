#!/usr/bin/env python3
"""Narrow, read-only static XLSX diagnostics. Not a validator or repair tool."""
from __future__ import annotations
import hashlib
import io
import json
import os
import re
import stat
import struct
import sys
import zipfile
import zlib
from xml.parsers import expat

VERSION = '0.1.0'
MAX_FILE = 16 * 1024 * 1024
MAX_MEMBER = 4 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_MEMBERS = 512
MAX_CENTRAL = 256 * 1024
MAX_RATIO = 200
MAX_DEPTH = 64
MAX_NODES = 120_000
MAX_FINDINGS = 200
MAIN = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
PKG = 'http://schemas.openxmlformats.org/package/2006/relationships'
CT = 'http://schemas.openxmlformats.org/package/2006/content-types'
SEP = '\x1f'
Q = lambda ns, local: ns + SEP + local
WORKBOOK = 'xl/workbook.xml'
BOOK_RELS = 'xl/_rels/workbook.xml.rels'
ROOT_RELS = '_rels/.rels'
TYPES = '[Content_Types].xml'
PART_PATTERN = r'[A-Za-z0-9_.\-\[\]/]+'
SHEET_PATTERN = r'xl/worksheets/[A-Za-z0-9_.-]+\.xml'
BASE_CTYPE = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml'
SHEET_CTYPE = 'application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml'
SCOPE = ('Static inspection of targeted constructs in canonical transitional XLSX only; '
         'not an OOXML/schema validator, importer execution, full security scan, or compatibility guarantee.')
DETAILS = {
    'DV_UNQUALIFIED_ID': {
        'severity':'known-risk','element':'worksheet/dataValidations/dataValidation',
        'attribute':'id (unqualified)',
        'observed':'openpyxl 3.1.5 normal load: TypeError: DataValidation.__init__() got an unexpected keyword argument \'id\'; read_only load/cell access can appear to pass lazily; full row consumption reproduced this error.'},
    'DV_NAMESPACED_ID': {
        'severity':'review','element':'worksheet/dataValidations/dataValidation',
        'attribute':'id (namespaced)',
        'observed':'Different from unqualified id. Synthetic x14:id passed openpyxl 3.1.5 normal and read_only loads; arbitrary namespaces not verified.'},
    'VIEW_LEGACY_SHOWZEROES': {
        'severity':'known-risk','element':'worksheet/sheetViews/sheetView',
        'attribute':'showZeroes (unqualified)',
        'observed':'openpyxl 3.1.5 normal and read_only loads: TypeError: SheetView.__init__() got an unexpected keyword argument \'showZeroes\'. Legitimate showZeros is not flagged.'},
    'VIEW_NAMESPACED_SHOWZEROES': {
        'severity':'review','element':'worksheet/sheetViews/sheetView',
        'attribute':'showZeroes (namespaced)',
        'observed':'Not equivalent to the reproduced unqualified attribute; importer result not established.'}
}
DV_PATH = tuple(Q(MAIN,x) for x in ('worksheet','dataValidations','dataValidation'))
VIEW_PATH = tuple(Q(MAIN,x) for x in ('worksheet','sheetViews','sheetView'))

class Reject(Exception):
    pass

def require(test, reason):
    if not test:
        raise Reject(reason)

def part_name(n, allow_dir=False):
    if allow_dir and n.endswith('/'):
        n=n[:-1]
    return bool(n and len(n)<=240 and re.fullmatch(PART_PATTERN,n)
                and all(p not in ('','.','..') for p in n.split('/')))

def active_content(s):
    t=s.lower()
    return any(x in t for x in ('vbaproject','macroenabled','macrosheet','activex','externallink'))

def read_snapshot(filename):
    require(filename.lower().endswith('.xlsx'),'NOT_XLSX_EXTENSION')
    # Never follow filesystem links where supported; never read a special device/FIFO.
    try:
        mode = os.lstat(filename).st_mode
        require(stat.S_ISREG(mode),'NOT_REGULAR_FILE')
        flags=os.O_RDONLY | getattr(os,'O_BINARY',0) | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_NONBLOCK',0)
        fd=os.open(filename,flags)
        with os.fdopen(fd,'rb') as f:
            before=os.fstat(f.fileno())
            require(stat.S_ISREG(before.st_mode),'NOT_REGULAR_FILE')
            require(0 < before.st_size <= MAX_FILE,'INPUT_SIZE_LIMIT')
            data=f.read(MAX_FILE+1)
            after=os.fstat(f.fileno())
            require(len(data)==before.st_size==after.st_size and before.st_mtime_ns==after.st_mtime_ns,'INPUT_CHANGED_WHILE_READING')
            require(len(data)<=MAX_FILE,'INPUT_SIZE_LIMIT')
    except OSError:
        raise Reject('INPUT_UNREADABLE') from None
    return data

def eocd_count(data):
    # Pre-cap directory size/count before ZipFile builds potentially large metadata lists.
    require(data.startswith(b'PK\x03\x04'),'NOT_ORDINARY_ZIP')
    offset=data.rfind(b'PK\x05\x06',max(0,len(data)-65_557))
    require(offset>=0 and offset+22<=len(data),'ZIP_EOCD')
    disk, cd_disk, disk_entries, entries, size, start, comment=struct.unpack_from('<4H2IH', data, offset+4)
    require(offset+22+comment==len(data),'ZIP_EOCD')
    require(disk==cd_disk==0 and disk_entries==entries,'MULTIDISK_OR_ZIP64')
    require(0<entries<=MAX_MEMBERS and 0<size<=MAX_CENTRAL,'ZIP_DIRECTORY_LIMIT')
    require(start+size==offset and start>=4,'ZIP_DIRECTORY_LAYOUT')
    return entries

def inspect_zip(data):
    count=eocd_count(data)
    with zipfile.ZipFile(io.BytesIO(data),'r') as z:
        infos=z.infolist()
        require(len(infos)==count,'ZIP_DIRECTORY_COUNT')
        names={}
        total=0
        for info in infos:
            n=info.orig_filename
            require(n==info.filename and part_name(n,allow_dir=True),'UNSAFE_MEMBER_PATH')
            folded=n.rstrip('/').casefold()
            require(folded not in names,'DUPLICATE_MEMBER')
            names[folded]=n
            require(not active_content(n),'ACTIVE_OR_EXTERNAL_CONTENT')
            require(not (info.flag_bits & 1),'ENCRYPTED_MEMBER')
            require(info.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED),'UNSUPPORTED_COMPRESSION')
            mode=(info.external_attr >> 16) & 0xFFFF
            ftype=stat.S_IFMT(mode)
            require(ftype in (0,stat.S_IFREG,stat.S_IFDIR),'UNSAFE_MEMBER_TYPE')
            require(not info.is_dir() or info.file_size==0,'UNSAFE_DIRECTORY_MEMBER')
            require(info.file_size<=MAX_MEMBER,'MEMBER_SIZE_LIMIT')
            require(info.file_size <= MAX_RATIO*max(1,info.compress_size),'COMPRESSION_RATIO_LIMIT')
            total+=info.file_size
            require(total<=MAX_TOTAL,'TOTAL_SIZE_LIMIT')
        # File-vs-directory prefixes are also ambiguous even though never extracted.
        file_names={i.filename.casefold() for i in infos if not i.is_dir()}
        for i in infos:
            comps=i.filename.rstrip('/').casefold().split('/')
            require(not any('/'.join(comps[:j]) in file_names for j in range(1,len(comps))),'MEMBER_PREFIX_COLLISION')
        required={TYPES,WORKBOOK,BOOK_RELS,ROOT_RELS}
        actual={i.filename for i in infos if not i.is_dir()}
        require(required<=actual,'MISSING_REQUIRED_PART')
        parsed={}
        for info in infos:
            if info.is_dir():
                continue
            with z.open(info,'r') as f:
                raw=f.read(MAX_MEMBER+1) # bounded read; checksum checked on EOF
            require(len(raw)==info.file_size<=MAX_MEMBER,'MEMBER_SIZE_MISMATCH')
            if info.filename.lower().endswith(('.xml','.rels')):
                parsed[info.filename]=parse_xml(info.filename,raw)
        return actual, parsed

def parse_xml(part,raw):
    p=expat.ParserCreate(namespace_separator=SEP)
    p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    stack=[]
    result={'root':None,'rels':{},'sheets':[],'types':{},'findings':[]}
    nodes=0
    def reject_doctype(*_):
        raise Reject('XML_DTD_OR_ENTITY')
    p.StartDoctypeDeclHandler=reject_doctype
    p.EntityDeclHandler=reject_doctype
    p.ExternalEntityRefHandler=reject_doctype
    p.SkippedEntityHandler=reject_doctype
    def start(name, attrs):
        nonlocal nodes
        stack.append(name)
        nodes+=1
        require(len(stack)<=MAX_DEPTH and nodes<=MAX_NODES,'XML_COMPLEXITY_LIMIT')
        require(len(attrs)<=256,'XML_ATTRIBUTE_LIMIT')
        if len(stack)==1:
            result['root']=name
        path=tuple(stack)
        if part.lower().endswith('.rels'):
            if len(stack)==2 and name==Q(PKG,'Relationship') and stack[0]==Q(PKG,'Relationships'):
                rid,t,target,mode=attrs.get('Id'),attrs.get('Type'),attrs.get('Target'),attrs.get('TargetMode','Internal')
                require(rid and len(rid)<=240 and rid not in result['rels'] and t and target,'MALFORMED_RELATIONSHIP')
                require(mode=='Internal','EXTERNAL_OR_UNKNOWN_RELATIONSHIP')
                require(not active_content(t) and not active_content(target),'ACTIVE_OR_EXTERNAL_CONTENT')
                # Internal absolute URLs or network paths are outside scope.
                require(':' not in target and '\\' not in target and not target.startswith('//'),'EXTERNAL_OR_UNKNOWN_RELATIONSHIP')
                result['rels'][rid]=(t,target)
        if part==TYPES and len(stack)==2 and stack[0]==Q(CT,'Types'):
            content=attrs.get('ContentType','')
            require(not active_content(content),'ACTIVE_OR_EXTERNAL_CONTENT')
            if name==Q(CT,'Override'):
                pn=attrs.get('PartName','')
                require(pn.startswith('/') and part_name(pn[1:]) and pn.casefold() not in result['types'],'MALFORMED_CONTENT_TYPES')
                result['types'][pn.casefold()]=(pn,content)
        if part==WORKBOOK and path==(Q(MAIN,'workbook'),Q(MAIN,'sheets'),Q(MAIN,'sheet')):
            rid=attrs.get(Q(REL,'id'))
            require(rid and len(rid)<=240,'MISSING_SHEET_RELATIONSHIP')
            result['sheets'].append(rid)
        if re.fullmatch(SHEET_PATTERN,part):
            codes=[]
            if path==DV_PATH:
                if 'id' in attrs:
                    codes.append('DV_UNQUALIFIED_ID')
                if any(k.endswith(SEP+'id') for k in attrs):
                    codes.append('DV_NAMESPACED_ID')
            elif path==VIEW_PATH:
                if 'showZeroes' in attrs:
                    codes.append('VIEW_LEGACY_SHOWZEROES')
                if any(k.endswith(SEP+'showZeroes') for k in attrs):
                    codes.append('VIEW_NAMESPACED_SHOWZEROES')
            for code in codes:
                require(len(result['findings'])<MAX_FINDINGS,'FINDINGS_LIMIT')
                event={'code':code,'line':p.CurrentLineNumber,'column':p.CurrentColumnNumber+1}
                if code=='VIEW_LEGACY_SHOWZEROES':
                    event['both_spellings_present']='showZeros' in attrs
                result['findings'].append(event)
    p.StartElementHandler=start
    p.EndElementHandler=lambda _:stack.pop()
    try:
        p.Parse(raw,True)
    except expat.ExpatError:
        raise Reject('MALFORMED_XML') from None
    if part.lower().endswith('.rels'):
        require(result['root']==Q(PKG,'Relationships'),'INVALID_RELATIONSHIPS_ROOT')
    return result

def relationship_part(t,base):
    if t.startswith('/'):
        p=t[1:]
    else:
        p=base+t
    require(part_name(p),'NONCANONICAL_PART_TARGET')
    return p

def workbook_findings(actual,parsed):
    require(parsed[TYPES]['root']==Q(CT,'Types'),'INVALID_CONTENT_TYPES_ROOT')
    require(parsed[WORKBOOK]['root']==Q(MAIN,'workbook'),'UNSUPPORTED_WORKBOOK_NAMESPACE')
    types=parsed[TYPES]['types']
    require(types.get('/'+WORKBOOK)==('/'+WORKBOOK, BASE_CTYPE),'UNSUPPORTED_WORKBOOK_CONTENT_TYPE')
    docrels=[tgt for t,tgt in parsed[ROOT_RELS]['rels'].values() if t==REL+'/officeDocument']
    require(len(docrels)==1 and relationship_part(docrels[0],'')==WORKBOOK,'UNSUPPORTED_WORKBOOK_TARGET')
    book=parsed[WORKBOOK]
    rels=parsed[BOOK_RELS]['rels']
    ids=book['sheets']
    require(ids and len(ids)==len(set(ids)),'MISSING_OR_DUPLICATE_SHEET')
    seen=set()
    findings=[]
    for index,rid in enumerate(ids,1):
        require(rid in rels,'MISSING_SHEET_RELATIONSHIP')
        typ,tgt=rels[rid]
        require(typ==REL+'/worksheet','UNSUPPORTED_SHEET_TYPE')
        part=relationship_part(tgt,'xl/')
        require(re.fullmatch(SHEET_PATTERN,part) and part in actual and part not in seen,'MISSING_OR_AMBIGUOUS_WORKSHEET')
        require(types.get(('/'+part).casefold())==('/'+part,SHEET_CTYPE),'INVALID_WORKSHEET_CONTENT_TYPE')
        require(parsed[part]['root']==Q(MAIN,'worksheet'),'UNSUPPORTED_WORKSHEET_NAMESPACE')
        seen.add(part)
        for event in parsed[part]['findings']:
            require(len(findings)<MAX_FINDINGS,'FINDINGS_LIMIT')
            findings.append({**event,**DETAILS[event['code']], 'worksheet_index':index,'part':part})
    require(seen=={n for n in actual if re.fullmatch(SHEET_PATTERN,n)},'ORPHAN_OR_AMBIGUOUS_WORKSHEET')
    return len(seen),findings

def scan(filename):
    output=dict(tool_version=VERSION, file=os.path.basename(filename),scope=SCOPE,
                input_sha256=None,status='rejected',findings=[],scanned_worksheets=0)
    try:
        data=read_snapshot(filename)
        output['input_sha256']=hashlib.sha256(data).hexdigest()
        actual, parsed=inspect_zip(data)
        worksheets, findings=workbook_findings(actual,parsed)
        output['scanned_worksheets']=worksheets
        output['findings']=findings
        output['status']=('known-risk' if any(f['severity']=='known-risk' for f in findings)
                          else 'review' if findings else 'clear')
    except Reject as e:
        output['reject_reason']=str(e)
    except (zipfile.BadZipFile,zlib.error,NotImplementedError,RuntimeError,ValueError,OSError,EOFError,struct.error,KeyError,IndexError,OverflowError):
        # Never relay parser exceptions or arbitrary XML/attribute content.
        output['reject_reason']='INVALID_OR_UNSUPPORTED_PACKAGE'
    return output

def main():
    if len(sys.argv)!=2 or sys.argv[1] in ('-h','--help'):
        print('Usage: python xlsx_preflight.py FILE.xlsx\nJSON only. Exit 0=no targeted flags; 1=known-risk/review; 2=rejected. No edits or repairs.')
        return 0 if len(sys.argv)==2 else 2
    result=scan(sys.argv[1])
    print(json.dumps(result,ensure_ascii=True,indent=2,sort_keys=True))
    return {'clear':0,'known-risk':1,'review':1,'rejected':2}[result['status']]

if __name__=='__main__':
    sys.exit(main())
