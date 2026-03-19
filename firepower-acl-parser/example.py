#!/usr/bin/env python3
"""
Cisco Firepower ACL Parser - 使用例

実行方法:
  python example.py                        # sample_config.txt を使用
  python example.py <config_file>          # 任意のコンフィグファイルを指定
"""

import sys
import json
from firepower_parser import FirepowerConfigParser

# ============================================================
# ユーザーの質問にある最小構成サンプルの検証
# ============================================================

MINIMAL_CONFIG = """
object network name-o1
 subnet 192.168.1.0 255.255.255.0

object network name-o2
 host 10.1.1.1

object-group service name-og1
 service-object tcp destination eq www
 service-object tcp destination eq https

object-group network neme-og2
 network-object host 172.16.0.1
 network-object host 172.16.0.3

object-group network neme-og3
 network-object object name-o1
 network-object object name-o2

access-list ACL-1 extended permit object-group name-og1 object-group neme-og2 object-group neme-og3
"""


def run_minimal_example():
    """質問に記載された最小構成のサンプルを検証"""
    print('=' * 60)
    print('【最小構成サンプルの検証】')
    print('=' * 60)

    parser = FirepowerConfigParser()
    parser.parse(MINIMAL_CONFIG)

    # IP アドレス数の辞書
    ip_counts = parser.get_ip_count_dict()

    print('\n■ 各オブジェクトの対象 IP アドレス数:')
    print(json.dumps(ip_counts, indent=2, ensure_ascii=False))

    print('\n■ 個別確認:')
    print(f'  name-o1 (subnet /24):   {parser.get_network_object_ip_count("name-o1")} IPs')
    print(f'  name-o2 (host):         {parser.get_network_object_ip_count("name-o2")} IPs')
    print(f'  neme-og3 (o1+o2):       {parser.get_network_group_ip_count("neme-og3")} IPs')
    print(f'    → 256 + 1 = 257 IPs (期待値: 257)')

    print('\n■ ACE 数の算出:')
    result = parser.count_aces('ACL-1')
    print(f'  ACL-1 の合計 ACE 数: {result["total"]}')
    print(f'  (期待値: 2 services × 2 src × 2 dst = 8 ACEs)')
    for e in result['entries']:
        print(
            f'    [{e["action"]}] {e["protocol"]}'
            f' | src={e["src"]}({e["src_count"]})'
            f' | dst={e["dst"]}({e["dst_count"]})'
            f' | proto={e["protocol_count"]}'
            f' | ACEs={e["ace_count"]}'
        )


def run_file_example(filepath: str):
    """コンフィグファイルを読み込んで解析"""
    print('=' * 60)
    print(f'【コンフィグファイルの解析】: {filepath}')
    print('=' * 60)

    parser = FirepowerConfigParser()
    parser.parse_file(filepath)

    # ---- IP アドレス数の辞書 ----
    ip_counts = parser.get_ip_count_dict()
    print('\n■ IP アドレス数の辞書:')
    print(json.dumps(ip_counts, indent=2, ensure_ascii=False))

    # ---- ACE 数の集計 ----
    print('\n■ ACL 展開 ACE 数:')
    grand_total = 0
    for acl_name in parser.acls:
        result = parser.count_aces(acl_name)
        grand_total += result['total']
        print(f'\n  ACL: {acl_name}  (ACE 合計: {result["total"]})')
        for e in result['entries']:
            print(
                f'    [{e["action"]}] {e["protocol"]}'
                f' | src={e["src"]}({e["src_count"]})'
                f' | dst={e["dst"]}({e["dst_count"]})'
                f' | proto={e["protocol_count"]}'
                f' | => {e["ace_count"]} ACEs'
            )
    print(f'\n  全 ACL の ACE 合計: {grand_total}')

    # ---- サマリ表示 ----
    print()
    parser.print_summary()


if __name__ == '__main__':
    # まず最小構成サンプルを検証
    run_minimal_example()

    print()

    # コンフィグファイルを解析
    config_file = sys.argv[1] if len(sys.argv) > 1 else 'sample_config.txt'
    run_file_example(config_file)
