// Verify the exact ECH config advertised by deployed DoH endpoints.
package main

import (
 "bytes"
 "context"
 "crypto/rand"
 "crypto/sha256"
 "crypto/tls"
 "encoding/base64"
 "encoding/binary"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/url"
 "os"
 "strings"
 "time"
)

func question(host string) ([]byte,error) {
 p:=make([]byte,12)
 if _,err:=rand.Read(p[:2]);err!=nil{return nil,err}
 p[2]=1;p[5]=1
 for _,label:=range strings.Split(host,".") {
  if len(label)==0||len(label)>63{return nil,fmt.Errorf("invalid label")}
  p=append(p,byte(len(label)));p=append(p,label...)
 }
 return append(p,0,0,65,0,1),nil
}
func dnsName(p []byte,start int)(string,int,error){
 pos,end:=start,-1
 seen:=map[int]bool{}
 var labels []string
 total:=1
 for {
  if pos>=len(p)||seen[pos]{return "",0,fmt.Errorf("invalid DNS name")}
  seen[pos]=true;n:=int(p[pos]);pos++
  if n&192==192 {
   if pos>=len(p){return "",0,fmt.Errorf("truncated pointer")}
   if end<0{end=pos+1}
   pos=(n&63)*256+int(p[pos]);continue
  }
  if n==0{if end<0{end=pos};return strings.Join(labels,"."),end,nil}
  if n>63||pos+n>len(p)||total+n+1>255{return "",0,fmt.Errorf("invalid label")}
  labels=append(labels,string(p[pos:pos+n]));pos+=n;total+=n+1
 }
}
func echConfig(p,q []byte,host string)([]byte,error){
 if len(p)<len(q)||!bytes.Equal(p[:2],q[:2])||binary.BigEndian.Uint16(p[2:4])&0xfa0f!=0x8000||
 binary.BigEndian.Uint16(p[4:6])!=1||!bytes.Equal(p[12:len(q)],q[12:]){
  return nil,fmt.Errorf("invalid DNS header/question")
 }
 off:=len(q)
 var found []byte
 var observed []string
 for i:=0;i<int(binary.BigEndian.Uint16(p[6:8]));i++{
  owner,next,err:=dnsName(p,off);if err!=nil{return nil,err};off=next
  if off+10>len(p){return nil,fmt.Errorf("truncated RR")}
  typ,cls,n:=binary.BigEndian.Uint16(p[off:]),binary.BigEndian.Uint16(p[off+2:]),int(binary.BigEndian.Uint16(p[off+8:]))
  off+=10;end:=off+n
  if end>len(p){return nil,fmt.Errorf("truncated RDATA")}
  if typ==65&&cls==1&&strings.EqualFold(owner,host){
   if n<3{return nil,fmt.Errorf("short HTTPS RR")}
   // Only ServiceMode at the queried host with the root target. Do not
   // follow aliases or silently select a different service endpoint.
   priority:=binary.BigEndian.Uint16(p[off:]);target,_,targetErr:=dnsName(p,off+2)
   if targetErr!=nil{return nil,targetErr}
   observed=append(observed,fmt.Sprintf("HTTPS owner=%s priority=%d target=%q",owner,priority,target))
   if priority>0&&p[off+2]==0{
    k:=off+3;last:=-1
    for k<end{
     if k+4>end{return nil,fmt.Errorf("truncated SvcParam")}
     key,size:=int(binary.BigEndian.Uint16(p[k:])),int(binary.BigEndian.Uint16(p[k+2:]))
     k+=4;if key<=last||k+size>end{return nil,fmt.Errorf("invalid SvcParam")}
     last=key
     observed=append(observed,fmt.Sprintf("key=%d len=%d",key,size))
     if key==5{
      if size<3||int(binary.BigEndian.Uint16(p[k:]))!=size-2{return nil,fmt.Errorf("invalid ECHConfigList length")}
      if found!=nil&&!bytes.Equal(found,p[k:k+size]){return nil,fmt.Errorf("ambiguous ECH configurations")}
      found=append([]byte(nil),p[k:k+size]...)
     }
     k+=size
    }
   }
  }
  off=end
 }
 if found==nil{return nil,fmt.Errorf("no matching ServiceMode ECH record; ANCOUNT=%d; %s",binary.BigEndian.Uint16(p[6:8]),strings.Join(observed,"; "))}
 return found,nil
}
type result struct{
 Endpoint string `json:"endpoint"`
 Host string `json:"host"`
 DNSConfig bool `json:"dns_config"`
 Verified bool `json:"verified"`
 ConfigSHA256 string `json:"config_sha256,omitempty"`
 Error string `json:"error,omitempty"`
 JSONDiagnostic string `json:"json_diagnostic,omitempty"`
}
// Cross-check JSON only on a wire extraction failure. Never use JSON as
// a replacement for the advertised wire configuration or print raw configs.
func jsonDiagnostic(client *http.Client,endpoint,host string)string{
 query:=url.Values{"domain":{host},"type":{"HTTPS"},"enhance":{"off"}}
 resp,err:=client.Get(endpoint+"/api/query?"+query.Encode());if err!=nil{return "JSON request failed: "+err.Error()}
 defer resp.Body.Close()
 if resp.StatusCode!=200{return fmt.Sprintf("JSON status=%d",resp.StatusCode)}
 var d struct{ ECH string `json:"ech"`; Source string `json:"echSource"`; TTL int `json:"ttl"` }
 if err=json.NewDecoder(io.LimitReader(resp.Body,65536)).Decode(&d);err!=nil{return "JSON decode failed: "+err.Error()}
 if d.ECH==""{return fmt.Sprintf("ECH absent source=%s ttl=%d",d.Source,d.TTL)}
 quoted:=strings.HasPrefix(d.ECH,"\"")&&strings.HasSuffix(d.ECH,"\"")
 normalized:=strings.Trim(d.ECH,"\"")
 normalized=strings.NewReplacer("-","+","_","/").Replace(normalized)
 decoded,e:=base64.RawStdEncoding.DecodeString(strings.TrimRight(normalized,"="))
 valid:=e==nil&&len(decoded)>2&&int(binary.BigEndian.Uint16(decoded))==len(decoded)-2
 return fmt.Sprintf("ECH present quoted=%t decoded-list-valid=%t source=%s ttl=%d",quoted,valid,d.Source,d.TTL)
}
func probe(endpoint,host string) (r result){
 r.Endpoint=endpoint;r.Host=host
 fail:=func(err error)result{r.Error=err.Error();return r}
 q,err:=question(host);if err!=nil{return fail(err)}
 req,err:=http.NewRequest("POST",endpoint+"/ech?enhance=off",bytes.NewReader(q));if err!=nil{return fail(err)}
 req.Header.Set("Content-Type","application/dns-message");req.Header.Set("Accept","application/dns-message")
 client:=&http.Client{Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 resp,err:=client.Do(req);if err!=nil{return fail(err)}
 defer resp.Body.Close()
 if resp.StatusCode!=200||!strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")),"application/dns-message"){return fail(fmt.Errorf("unexpected DoH HTTP status or content type: %d",resp.StatusCode))}
 packet,err:=io.ReadAll(io.LimitReader(resp.Body,65536));if err!=nil{return fail(err)}
 if len(packet)>65535{return fail(fmt.Errorf("oversize DNS response"))}
 config,err:=echConfig(packet,q,host);if err!=nil{
  r.JSONDiagnostic=jsonDiagnostic(client,endpoint,host)
  return fail(err)
 }
 r.DNSConfig=true;sum:=sha256.Sum256(config);r.ConfigSHA256=hex.EncodeToString(sum[:])
 // Do not accept retry configs or fall back to plain TLS. Use system DNS
 // for the TCP connection; this tests the ECH config, not Worker IP hints.
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
 d:=tls.Dialer{NetDialer:&net.Dialer{Timeout:8*time.Second},Config:&tls.Config{
  ServerName:host,MinVersion:tls.VersionTLS13,EncryptedClientHelloConfigList:config,NextProtos:[]string{"h2","http/1.1"},
 }}
 conn,err:=d.DialContext(ctx,"tcp",net.JoinHostPort(host,"443"));if err!=nil{return fail(err)}
 defer conn.Close()
 state:=conn.(*tls.Conn).ConnectionState()
 r.Verified=state.ECHAccepted&&len(state.VerifiedChains)>0
 if !r.Verified{return fail(fmt.Errorf("ECH acceptance and certificate validation required"))}
 return r
}
func main(){
 endpoints:=[]string{"https://doh-ech-test.shizuku2023.workers.dev","https://doh-ech.shizuku2023.workers.dev"}
 hosts:=[]string{"cloudflare.com","www.facebook.com","www.instagram.com"}
 var results []result
 for _,endpoint:=range endpoints{
  for _,host:=range hosts{
   r:=probe(endpoint,host);results=append(results,r)
   fmt.Printf("%s %s DNSConfig=%t ECHAccepted=%t error=%s json=%s\n",endpoint,host,r.DNSConfig,r.Verified,r.Error,r.JSONDiagnostic)
  }
 }
 data,err:=json.MarshalIndent(results,"","  ");if err!=nil{panic(err)}
 if err=os.WriteFile("worker-ech-probe.json",data,0600);err!=nil{panic(err)}
 for _,r:=range results{if !r.Verified{os.Exit(1)}}
}
