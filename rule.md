• 可以，按你现在这版实现，最直接的用法是：
  
  - --rules <规则文件路径>       
  - --default-action <direct|proxy>
  - 如果规则里用了域名规则，必须加 --dns virtual  
  
  你的场景里，google.com.hk 走代理，baidu.com 直连，最简单配置如下。   
  
  规则文件 
  例如建一个 rules.txt：  
  
  # 精确域名  
  proxy domain:google.com.hk       
  direct domain:baidu.com 
  
  # 子域名也要一起匹配时，用 domain-suffix     
  proxy domain-suffix:google.com.hk
  direct domain-suffix:baidu.com   
  
  # 也支持 IP/CIDR     
  # proxy cidr:8.8.8.0/24
  # direct cidr:220.181.0.0/16     
  
  说明：   
  
  - domain: 只匹配精确域名
  - domain-suffix: 匹配主域和子域  
  - cidr: 匹配 IP 段   
  - # 开头是注释       
  - 优先级是：
      1. domain        
      2. domain-suffix 
      3. cidr 
      4. --default-action 
  
  如果你的默认就是直连，其实 baidu.com 那两条可以不写，只保留 google 走代理即可。  
  
  启动命令 
  假设你的代理是本机 SOCKS5 127.0.0.1:1080：   
  
  tun2proxy-bin `      
    --setup ` 
    --proxy "socks5://127.0.0.1:1080" `        
    --dns virtual `    
    --rules ".\rules.txt" `        
    --default-action direct `      
    -v info
  
  如果你的代理不是本机，而是远端： 
  
  tun2proxy-bin `      
    --setup ` 
    --proxy "socks5://1.2.3.4:1080" ` 
    --dns virtual `    
    --rules ".\rules.txt" `        
    --default-action direct `      
    -v info
  
  推荐的最小规则       
  如果你的目标就是“除了 Google 走代理，其他都直连”，建议直接这样：     
  
  proxy domain:google.com.hk       
  proxy domain-suffix:google.com.hk
  
  然后命令里用：       
  
  --default-action direct 
  
  这样未命中的流量全部直连，不需要再写一堆 direct 规则。   
  4. 看日志时，能看到类似：
      - 命中哪条规则
      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP

  一个完整示例
  rules.txt：

  proxy domain:google.com.hk
  proxy domain-suffix:google.com.hk
  proxy domain:google.com
  proxy domain-suffix:google.com
  proxy domain:gstatic.com
  proxy domain-suffix:gstatic.com
      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP

  一个完整示例
  rules.txt：
      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP

  一个完整示例
      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP

  一个完整示例
      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP

      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP
      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP
      - 最终动作是 direct 还是 proxy
      - direct 时实际连接到哪个真实 IP

  一个完整示例
  rules.txt：

  proxy domain:google.com.hk
  proxy domain-suffix:google.com.hk
  proxy domain:google.com
  proxy domain-suffix:google.com
  proxy domain:gstatic.com
  proxy domain-suffix:gstatic.com
