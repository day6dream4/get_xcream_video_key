# get_xcream_video_key
一个用于获取xcream网站上视频解密密钥的脚本，全程由ai编写

首先需要有.wvd文件，我的是从自己的手机中导出的L3，导出方法网上有很多

1.在网页上打开视频页面，按F12打开开发人员工具后刷新页面点击播放

2.在network网页上搜索license，会有3个请求，随便点一个后，选择Headers，定位content-length最长的那个post请求，我的是4279长度

3.将Request URL中session和kid填入脚本对应的地方

4.选择post请求的Payload，左下角选择Base64<img width="197" height="150" alt="image" src="https://github.com/user-attachments/assets/e4ae6892-7d34-4d50-9952-1761500aff19" />，将其全部复制后填入脚本中的B64_PAYLOAD栏位

5.根据请求头填入对应的cookie、Origin、Referer

6.运行查看结果，在倒数第二行看到对应输出<KID>:<KEY><img width="226" height="92" alt="image" src="https://github.com/user-attachments/assets/35633439-89a9-4807-8a78-87471da25ec7" />

7.在network网页上搜索mpd，下载对应的视频和音轨后即可用该密钥解密
