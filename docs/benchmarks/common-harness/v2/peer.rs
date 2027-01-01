//! Independent finite SNMPv2c loopback fixture. std only; no SNMP implementation under test.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, BufRead, Write};
use std::net::UdpSocket;
use std::ops::Bound::{Excluded,Unbounded};
use std::time::{Duration,Instant};

type Rows=BTreeMap<Vec<u32>,i32>;
fn tlv(t:u8,b:&[u8])->Vec<u8>{
    let mut p=vec![t];
    if b.len()<128 {p.push(b.len() as u8)} else {
        let n=b.len().to_be_bytes();let s=n.iter().position(|x| *x!=0).unwrap();
        p.push(0x80+(n.len()-s) as u8);p.extend(&n[s..])
    };p.extend(b);p
}
fn parts(mut b:&[u8])->Result<Vec<(u8,&[u8])>,()>{
    let mut p=vec![];
    while !b.is_empty(){
        if b.len()<2{return Err(())}let t=b[0];let mut n=b[1] as usize;b=&b[2..];
        if n>=128 {let k=n-128;if k==0||k>3||b.len()<k{return Err(())}n=0;
            for &v in &b[..k]{n=n*256+v as usize}b=&b[k..]}
        if n>b.len(){return Err(())}p.push((t,&b[..n]));b=&b[n..];
    }Ok(p)
}
fn integer(n:i32)->Vec<u8>{let b=n.to_be_bytes();let mut k=0;
    while k<3&&((b[k]==0&&b[k+1]<128)||(b[k]==255&&b[k+1]>=128)){k+=1}
    tlv(2,&b[k..])
}
fn oid(b:&[u8])->Result<Vec<u32>,()>{
    let mut vals=vec![];let mut n=0u32;
    for &v in b {n=n.checked_mul(128).and_then(|x|x.checked_add((v&127) as u32)).ok_or(())?;
        if v&128==0{vals.push(n);n=0}}
    if vals.first()!=Some(&43)||b.last().ok_or(())?&128!=0{return Err(())}
    vals[0]=3;vals.insert(0,1);Ok(vals)
}
fn oid_tlv(x:&[u32])->Vec<u8>{let mut b=vec![43];
    for &val in &x[2..]{let mut n=val;let mut arc=vec![(n&127)as u8]; n>>=7;
        while n!=0{arc.push(128|(n&127)as u8);n>>=7}b.extend(arc.iter().rev())}
    tlv(6,&b)
}
fn rows()->Rows{
    let mut m=Rows::new(); let root=[1,3,6,1,4,1,32473,11];
    let mut put=|suffix:&[u32],v:i32|{let mut k=root.to_vec();k.extend(suffix);m.insert(k,v);};
    for (t,n) in [(1,16),(3,256)]{for i in 1..=n{put(&[t,i],i as i32-9)}}
    let mut j=0;for c in [1,4,17]{for i in 1..=8{j+=1;put(&[2,c,i*(c+2)*127], j-9)}}
    for i in 1..=8{put(&[4,i],-99)}
    for (br,w,d) in [(8,1u32,500u32),(9,32,20)]{for t in 0..w{for j in 0..d{
        put(&[br,t+1,j+1],(t*d+j) as i32-340)}}}m
}
fn response(b:&[u8],m:&Rows)->Result<Vec<u8>,()>{
    let outer=parts(b)?;let [(48,body)] = outer.as_slice() else{return Err(())};
    let message=parts(body)?;let [(2,[1]),(4,community),(tag,pdu)]=message.as_slice() else{return Err(())};
    if *community!=b"fixture"{return Err(())}
    let fields=parts(pdu)?;let [(2,rid),(2,[0]),(2,[rep]),(48,vbs)]=fields.as_slice() else{return Err(())};
    let mut vb=vec![];for (st,x) in parts(vbs)?{if st!=48{return Err(())}
        let binding=parts(x)?;let [(6,o),(5,[])]=binding.as_slice() else{return Err(())};let key=oid(o)?;
        let found:Vec<_>=match (*tag,*rep){(160,0)=>vec![m.get_key_value(&key).ok_or(())?],
            (161,0)|(165,8)=>m.range((Excluded(key),Unbounded)).take(if *tag==161 {1}else{8}).collect(),
            _=>return Err(())};
        if found.is_empty(){return Err(())}
        for (k,v) in found{let mut pair=oid_tlv(k);pair.extend(integer(*v));vb.extend(tlv(48,&pair))}
    }
    let mut p=tlv(2,rid);p.extend(integer(0));p.extend(integer(0));p.extend(tlv(48,&vb));
    let mut msg=integer(1);msg.extend(tlv(4,b"fixture"));msg.extend(tlv(162,&p));Ok(tlv(48,&msg))
}
fn hex(b:&[u8])->String{let mut o=String::with_capacity(b.len()*2);for &x in b{write!(o,"{:02x}",x).unwrap()}o}
fn quiet_by(mut recv:impl FnMut(Duration)->io::Result<bool>)->io::Result<usize>{
    let deadline=Instant::now()+Duration::from_millis(25);let mut seen=0usize;
    while seen<16{let left=deadline.saturating_duration_since(Instant::now());
        if left.is_zero()||!recv(left)?{break}seen+=1}
    Ok(seen)
}
fn report_quiet(count:usize)->io::Result<()>{
    println!("{{\"window_ms\":25,\"extra\":{},\"limited\":{}}}",count,count==16);
    io::stdout().flush()
}
fn quiet(s:&UdpSocket)->io::Result<()>{
    let mut b=[0u8;65535];let n=quiet_by(|wait|{
        s.set_read_timeout(Some(wait))?;
        match s.recv_from(&mut b){Ok(_)=>Ok(true),Err(e) if matches!(e.kind(),
            io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>Ok(false),Err(e)=>Err(e)}
    })?;s.set_read_timeout(Some(Duration::from_secs(4)))?;report_quiet(n)
}
fn main()->Result<(),Box<dyn std::error::Error>>{
    if std::env::args().nth(1).as_deref()==Some("--quiet-selftest"){
        let mut extra=Some(());let n=quiet_by(|_|Ok(extra.take().is_some()))?;
        report_quiet(n)?;return Ok(())
    }
    let data=rows();
    if std::env::args().nth(1).as_deref()==Some("--vectors") {
        for line in io::stdin().lock().lines().take(4096){
            let line=line?;if line.len()>65534||line.len()%2!=0{return Err("vector size".into())}
            let msg:Result<Vec<_>,_>=(0..line.len()).step_by(2).map(|i|u8::from_str_radix(&line[i..i+2],16)).collect();
            println!("{}",hex(&response(&msg?,&data).map_err(|_|"fixture request")?));
        }return Ok(())
    }
    let s=UdpSocket::bind("127.0.0.1:0")?;
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    let guard=Vec::<u8>::new().try_reserve_exact(1usize<<30).is_err();if !guard{return Err("cap missing".into())}
    println!("{{\"port\":{},\"reserve_1g_failed\":true}}",s.local_addr()?.port());io::stdout().flush()?;
    let mut lines=io::stdin().lock().lines();let mut kept=vec![];
    while let Some(line)=lines.next(){let line=line?;let cmd=line.trim_matches('"');
        if let Some(count)=cmd.strip_prefix("begin:"){
            let n:usize=count.parse()?;if n==0||n>8192||!kept.is_empty(){return Err("budget/phase".into())}
            kept.reserve(n);quiet(&s)?;let mut buf=[0u8;65535]; let mut used=0;
            for _ in 0..n{let (sz,peer)=s.recv_from(&mut buf)?;if !peer.ip().is_loopback(){return Err("local only".into())}
                let reply=response(&buf[..sz],&data).map_err(|_|"nonfixture request")?;
                if s.send_to(&reply,peer)?!=reply.len(){return Err("send".into())}
                used+=sz+reply.len();if used>12<<20{return Err("capture budget".into())}
                kept.push((peer.port(),buf[..sz].to_vec(),reply));}
        }else if cmd=="end"{println!("\"stop-clock\"");io::stdout().flush()?
        }else if cmd=="dump"{quiet(&s)?;for (port,req,resp) in kept.drain(..){println!("[{},\"{}\",\"{}\"]",port,hex(&req),hex(&resp))}
            println!("\"done\"");io::stdout().flush()?
        }else if cmd=="stop"{if !kept.is_empty(){return Err("unfinished phase".into())}quiet(&s)?;return Ok(())
        }else{return Err("command".into())}
    }Ok(())
}

