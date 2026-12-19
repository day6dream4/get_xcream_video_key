# ============================== 导入依赖 ==============================
# 标准库：Base64 编解码、SHA-256 校验、环境变量读取、路径处理
import base64
import hashlib
import os
from pathlib import Path

# 第三方 HTTP 库：向 license 服务器发送 POST 请求
import requests

# pywidevine：Widevine CDM、设备凭证、PSSH 以及协议 protobuf 结构
from pywidevine.pssh import PSSH
from pywidevine.cdm import Cdm
from pywidevine.device import Device
from pywidevine.license_protocol_pb2 import License, LicenseRequest, SignedMessage


# ============================== 全局配置 ==============================
# License 接口地址：完整 URL 由 HOST + PATH 组成
HOST = "https://www.xcream.net"
PATH = "/license/widevine"

# URL 查询参数：这两个值是站点播放会话中的值，不是 pywidevine 的 session
# session：站点本次播放/授权流程的会话标识
# KID：本次内容的 KID（与旧 challenge 中 PSSH 的 content_id 对应）
# widevine post请求的参数https://www.xcream.net/license/widevine?session=会话session&KID=会话kid
params = {
    "session": "会话session",
    "KID": "会话kid",
}

# 旧 challenge：Base64 编码的 SignedMessage(LICENSE_REQUEST)
# 它是由浏览器（RSA-1024）生成的，和本脚本的 device.wvd（RSA-2048）不匹配，
# 因此不能直接拿它的 license_resp.bin 来 parse_license。
# 这里只从它里面提取 Widevine PSSH 初始化数据，再用本机 WVD 重新生成 challenge。
B64_PAYLOAD = "widevine post请求响应的Base64数据"

# HTTP 请求头：模仿浏览器的 license 请求
# Cookie 是站点登录凭据；下方也提供了改从环境变量 LICENSE_COOKIE 读取的写法
headers = {
    "Accept": "*/*",
    "Content-Type": "application/octet-stream",
    "Cookie": "widevine post请求头包含的Cookie",
    "Origin": "https://www.x-liberty.net",
    "Referer": "https://www.x-liberty.net/",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
    ),
}

# 可选：不把 Cookie 写死在源码里，改为读取环境变量 LICENSE_COOKIE
# # Cookie 从环境变量读取，避免写进源码
# COOKIE = os.environ.get("LICENSE_COOKIE", "")
# if COOKIE:
#     headers["Cookie"] = COOKIE

# WVD_FILE：本机 Widevine 设备凭证（Android L3，RSA-2048）
# WVD 必须和生成 challenge 的设备一致，否则 parse_license 无法解密 session_key
# 这里换成你的device.wvd路径
WVD_FILE = Path(r"I:\VScodeProject\cdmTest\device\cdm-credentials\device.wvd")

# 保存服务器返回的 license 响应，便于排查问题
LICENSE_FILE = Path("license_resp.bin")

# 历史保留的开关：当前 main() 始终会重新请求一份新 license，并没有读取它
USE_SAVED_LICENSE = False


def extract_pssh_from_challenge(challenge_bytes: bytes) -> PSSH:
    """
    从旧 challenge 中提取 Widevine PSSH（内容初始化数据）。

    旧 challenge 由另一台设备签发，不能直接拿来解析 license；
    但其中 content_id.widevine_pssh_data.pssh_data[0] 是 Widevine PSSH 数据。
    取出并包装成 PSSH 对象后，可以交给当前 device.wvd 重新生成新 challenge。
    """
    # 第 1 步：把旧 challenge 解析成最外层的 SignedMessage
    signed = SignedMessage()
    signed.ParseFromString(challenge_bytes)

    # 只接受 LICENSE_REQUEST 类型的签名消息
    if signed.type != SignedMessage.MessageType.Value("LICENSE_REQUEST"):
        raise ValueError("B64_PAYLOAD 不是 LICENSE_REQUEST")

    # 第 2 步：读取 SignedMessage.msg 中真正的 LicenseRequest
    req = LicenseRequest()
    req.ParseFromString(signed.msg)

    # content_id 有多个变体；Widevine CENC 内容使用的是 widevine_pssh_data
    which = req.content_id.WhichOneof("content_id_variant")
    if which != "widevine_pssh_data":
        raise ValueError(f"不支持的 content_id 类型: {which}")

    # pssh_data 可能包含多段，这里取第一段（本媒体只有一段）
    pssh_data = req.content_id.widevine_pssh_data.pssh_data
    if not pssh_data:
        raise ValueError("challenge 中没有 pssh_data")

    # 第 3 步：包装成 pywidevine 的 PSSH 对象，供 get_license_challenge() 使用
    return PSSH(pssh_data[0])


def decode_base64_payload(b64_str: str) -> bytes:
    """解码 Base64 文本：去掉空白字符并自动补齐 '=' 填充。"""
    cleaned = "".join(b64_str.split())
    cleaned += "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.b64decode(cleaned, validate=False)


def fetch_license(payload_bytes: bytes) -> bytes:
    """
    把 challenge 以 application/octet-stream 发到站点的 license 接口，
    返回 license 响应字节（二进制 protobuf，或纯 Base64 文本解码后的字节）。
    """
    # 去掉可能写死的 Content-Length，让 requests 按实际 challenge 长度自动生成
    safe_headers = {
        k: v for k, v in headers.items() if k.lower() != "content-length"
    }

    # 发送 POST 请求：URL = HOST + PATH，同时带上站点会话参数 params
    resp = requests.post(
        HOST + PATH,
        params=params,
        headers=safe_headers,
        data=payload_bytes,
        timeout=15,
    )

    # 打印请求与响应摘要，便于排查 HTTP 状态、Content-Type 等问题
    print("Bytes len:", len(payload_bytes))
    print("Status:", resp.status_code)
    print("Content-Type:", resp.headers.get("Content-Type"))
    print("Headers:", dict(resp.headers))

    # 状态码非 2xx 时直接抛异常
    resp.raise_for_status()
    raw = resp.content

    # 尝试按 UTF-8 解码响应
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # 正常情况下 license 是二进制 SignedMessage，直接返回原始字节
        return raw

    # 能按文本解码：先打印出来，可能是错误信息、JSON 或纯 Base64 license
    print("Text:", text[:2000])
    try:
        # 有些接口返回纯 Base64 文本，这里统一解码成 license 字节
        return decode_base64_payload(text)
    except Exception as exc:
        raise RuntimeError(
            "服务器返回的是文本而不是二进制 license，请检查 Text 或 JSON 响应格式"
        ) from exc

def main() -> None:
    """
    完整流程：
    1. 解码旧 challenge，取出其中的 Widevine PSSH 初始化数据
    2. 加载 device.wvd，创建 CDM 实例并打开会话
    3. 设置隐私模式服务证书，使新 challenge 也使用 encrypted_client_id
    4. 用当前设备重新生成新的 challenge
    5. 把新 challenge 发给 license 接口，拿到 license 响应
    6. 把 license 响应保存到 license_resp.bin
    7. 在当前会话里解析 license，得到 CONTENT key
    8. 打印 CONTENT key（KID:KEY），供后续解密媒体使用
    9. finally 中关闭会话，释放密钥和上下文
    """

    # ============ 第 1 步：解码旧 challenge，提取 Widevine PSSH ============
    # 旧 challenge 只用来提取内容初始化数据，不再把它直接发给服务器
    old_challenge = decode_base64_payload(B64_PAYLOAD)
    pssh = extract_pssh_from_challenge(old_challenge)
    # 打印 PSSH 中的 key_id，方便与 params["KID"] 对照
    print("[+] PSSH KIDs:", [k.hex for k in pssh.key_ids])

    # ============ 第 2 步：加载 WVD，创建 CDM 并打开会话 ============
    # Device.load() 加载设备凭证（RSA 私钥 + Client ID）
    device = Device.load(WVD_FILE)
    # 用设备对象创建 Cdm 实例
    cdm = Cdm.from_device(device)
    # 打开一个会话；后续 challenge、context、content key 都绑定在这个 sid 上
    sid = cdm.open()
    print("[+] CDM session:", sid.hex())

    # 无论成功还是抛异常，最后都要关闭会话
    try:
        # ============ 第 3 步：启用隐私模式的服务证书 ============
        # 旧 challenge 用的是 encrypted_client_id（privacy mode），
        # 这里设置 Google 的公共 privacy certificate，让新 challenge 采用同样的方式
        cdm.set_service_certificate(sid, Cdm.common_privacy_cert)

        # ============ 第 4 步：用当前 device.wvd 生成新的 challenge ============
        # 这一步同时会把该 challenge 的 context 写入当前 sid，
        # 供后面的 cdm.parse_license() 使用
        challenge = cdm.get_license_challenge(sid, pssh)
        print("[+] New challenge bytes:", len(challenge))

        # ============ 第 5 步：把新 challenge 发给 license 接口，取得响应 ============
        license_bytes = fetch_license(challenge)

        # ============ 第 6 步：保存 license 响应并打印摘要 ============
        LICENSE_FILE.write_bytes(license_bytes)
        print("Saved:", LICENSE_FILE.resolve())
        print("License bytes:", len(license_bytes))
        print("SHA256:", hashlib.sha256(license_bytes).hexdigest())

        # ============ 第 7 步：解析 license，加载 CONTENT key ============
        # 这里不再需要 prime_context()，
        # get_license_challenge() 已经在当前会话里写好了 context。
        # 必须在同一个 sid 且尚未 close() 之前调用，否则会报 InvalidContext。
        cdm.parse_license(sid, license_bytes)

        # ============ 第 8 步：取出并打印 CONTENT 密钥 ============
        # 只筛选 CONTENT 类型，不要使用 SIGNING 之类的其他密钥
        content_keys = cdm.get_keys(sid, "CONTENT")
        if not content_keys:
            raise RuntimeError("license 中没有 CONTENT 类型密钥")

        # 输出格式为 KID:KEY（十六进制），可直接用于后续解密
        for key in content_keys:
            print(f"<KID>:<KEY>  {key.kid.hex}:{key.key.hex()}")

    finally:
        # ============ 第 9 步：关闭会话 ============
        # 清理会话中保存的 context 与 key，避免占用会话名额
        cdm.close(sid)
        print("[+] CDM session closed")


# 脚本入口：直接运行本文件时执行 main()
if __name__ == "__main__":
    main()
