#!/usr/bin/env python3
"""Read-only ELF, PE and WebAssembly metadata inspector."""
import argparse, json, struct, sys
from pathlib import Path

class FormatError(ValueError): pass

def uleb(data, pos):
    value = shift = 0
    while pos < len(data) and shift <= 63:
        b = data[pos]; pos += 1
        value |= (b & 0x7f) << shift
        if not b & 0x80: return value, pos
        shift += 7
    raise FormatError('invalid or truncated ULEB128')

def wasm_name(data, pos):
    n, pos = uleb(data, pos)
    end = pos + n
    if end > len(data): raise FormatError('truncated WebAssembly name')
    return data[pos:end].decode('utf-8', 'replace'), end

def parse_wasm(data):
    if len(data) < 8 or data[:4] != b'\0asm': raise FormatError('not a WebAssembly module')
    version = struct.unpack_from('<I', data, 4)[0]
    pos, sections, imports, exports = 8, [], [], []
    while pos < len(data):
        sid = data[pos]; pos += 1
        size, pos = uleb(data, pos); end = pos + size
        if end > len(data): raise FormatError('section extends beyond file')
        name = {0:'custom',1:'type',2:'import',3:'function',4:'table',5:'memory',6:'global',7:'export',8:'start',9:'element',10:'code',11:'data',12:'data-count'}.get(sid, f'unknown-{sid}')
        sections.append({'id':sid,'name':name,'size':size})
        cur = pos
        if sid == 0:
            custom, _ = wasm_name(data[:end], cur); sections[-1]['custom_name'] = custom
        elif sid in (2,7):
            count, cur = uleb(data, cur)
            target = imports if sid == 2 else exports
            for _ in range(min(count, 100000)):
                nm, cur = wasm_name(data[:end], cur)
                if sid == 2:
                    mod, cur = wasm_name(data[:end], cur)
                    kind = data[cur]; cur += 1
                    target.append({'module':nm,'name':mod,'kind':kind})
                    if kind == 0: _,cur=uleb(data[:end],cur)
                    elif kind == 1:
                        cur += 1; flags,cur=uleb(data[:end],cur); _,cur=uleb(data[:end],cur)
                        if flags & 1: _,cur=uleb(data[:end],cur)
                    elif kind == 2:
                        flags,cur=uleb(data[:end],cur); _,cur=uleb(data[:end],cur)
                        if flags & 1: _,cur=uleb(data[:end],cur)
                    elif kind == 3: cur += 2
                    else: raise FormatError('unknown import kind')
                else:
                    kind=data[cur]; cur += 1; index,cur=uleb(data[:end],cur)
                    target.append({'name':nm,'kind':kind,'index':index})
        pos = end
    return {'format':'WebAssembly','version':version,'file_size':len(data),'sections':sections,'imports':imports,'exports':exports}

def parse_elf(data):
    if len(data)<16 or data[:4]!=b'\x7fELF': raise FormatError('not an ELF file')
    cls, enc = data[4], data[5]
    if cls not in (1,2) or enc not in (1,2): raise FormatError('unsupported ELF class or byte order')
    endian = '<' if enc==1 else '>'
    if cls==2: fmt=endian+'HHIQQQIHHHHHH'; need=64
    else: fmt=endian+'HHIIIIIHHHHHH'; need=52
    if len(data)<need: raise FormatError('truncated ELF header')
    v=struct.unpack_from(fmt,data,16)
    typ,machine,version,entry,phoff,shoff,flags,ehsize,phentsize,phnum,shentsize,shnum,shstrndx=v
    return {'format':'ELF','class':64 if cls==2 else 32,'endianness':'little' if enc==1 else 'big','type':typ,'machine':machine,'entry_point':entry,'program_headers':phnum,'section_headers':shnum,'file_size':len(data)}

def parse_pe(data):
    if len(data)<64 or data[:2]!=b'MZ': raise FormatError('not a PE file (missing MZ signature)')
    off=struct.unpack_from('<I',data,0x3c)[0]
    if off+24>len(data) or data[off:off+4]!=b'PE\0\0': raise FormatError('invalid PE signature offset')
    machine,nsec,stamp,_,_,opt_size,chars=struct.unpack_from('<HHIIIHH',data,off+4)
    opt=off+24
    if opt+opt_size>len(data): raise FormatError('truncated PE optional header')
    magic=struct.unpack_from('<H',data,opt)[0] if opt_size>=2 else 0
    if magic==0x20b:
        entry=struct.unpack_from('<I',data,opt+16)[0] if opt_size>=20 else None
        image=struct.unpack_from('<Q',data,opt+24)[0] if opt_size>=32 else None
        kind='PE32+'
    elif magic==0x10b:
        entry=struct.unpack_from('<I',data,opt+16)[0] if opt_size>=20 else None
        image=struct.unpack_from('<I',data,opt+28)[0] if opt_size>=32 else None
        kind='PE32'
    else: raise FormatError('unknown PE optional-header format')
    sections=[]; p=opt+opt_size
    for i in range(min(nsec,4096)):
        if p+40>len(data): raise FormatError('truncated PE section table')
        name=data[p:p+8].split(b'\0',1)[0].decode('ascii','replace')
        vsize,vaddr,rawsize,rawptr=struct.unpack_from('<IIII',data,p+8)
        sections.append({'name':name,'virtual_size':vsize,'virtual_address':vaddr,'raw_size':rawsize,'raw_offset':rawptr})
        p+=40
    return {'format':'PE','optional_header':kind,'machine':machine,'sections':sections,'entry_point_rva':entry,'image_base':image,'file_size':len(data)}

def inspect(data):
    if data.startswith(b'\x7fELF'): return parse_elf(data)
    if data.startswith(b'MZ'): return parse_pe(data)
    if data.startswith(b'\0asm'): return parse_wasm(data)
    raise FormatError('unrecognized format; supported: ELF, PE, WebAssembly')

def self_test():
    sample=b'\0asm'+struct.pack('<I',1)+b'\x00\x01\x00'
    assert inspect(sample)['format']=='WebAssembly'
    try: inspect(b'bad')
    except FormatError: pass
    else: raise AssertionError('unknown format accepted')
    print('self-test: OK')

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('file',nargs='?'); ap.add_argument('--json',action='store_true'); ap.add_argument('--self-test',action='store_true'); a=ap.parse_args()
    if a.self_test: self_test(); return 0
    if not a.file: ap.error('provide a binary file or --self-test')
    try: result=inspect(Path(a.file).read_bytes())
    except (OSError,FormatError) as e: print(f'error: {e}',file=sys.stderr); return 2
    if a.json: print(json.dumps(result,indent=2))
    else:
        for k,v in result.items(): print(f'{k.replace("_"," ").title()}: {v}')
    return 0
if __name__=='__main__': raise SystemExit(main())