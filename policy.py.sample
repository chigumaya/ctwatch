# ctwatch 証明書ポリシー設定
# Python の辞書・リストリテラルとして記述する（コメント可）
{
    "version": 1,
    "domains": [
        {
            "domain": "example.com",
            # 任意: 許可する issuer（完全一致）
            "issuers": ["Let's Encrypt"],
            # 任意: 監視対象ドメイン配下で許可する SAN（完全一致）
            # "*.example.com" は SAN "*.example.com" だけに一致し、foo.example.com には一致しない
            "sans": ["example.com", "*.example.com"],
        },
        {
            "domain": "example.net",
        },
    ],
}
