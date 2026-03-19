#!/usr/bin/env python3
"""
Cisco Firepower ACL Parser

このモジュールは Cisco Firepower/ASA のコンフィグレーションを解析し、
以下の情報を管理します:
  - network object / service object
  - object-group network / object-group service
  - access-list (extended ACL)

各オブジェクト・グループについて「対象 IP アドレス数」と「エントリ数」を管理し、
ACL が展開された際の ACE (Access Control Entry) 数を算出します。

ACE 数の計算式:
  ACE 数 = プロトコルエントリ数 × 送信元エントリ数 × 宛先エントリ数

  ※ エントリ数 = object-group 内の network-object / service-object の数
     (host や subnet は IP アドレス数に関わらず 1 エントリ)
"""

import re
import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# データクラス
# ---------------------------------------------------------------------------

@dataclass
class NetworkEntry:
    """ネットワークエントリ (host / subnet / range の 1 行分)"""
    entry_type: str   # 'host' | 'subnet' | 'range'
    value: str        # 'x.x.x.x' | 'x.x.x.x/prefix' | 'start-end'

    @property
    def ip_count(self) -> int:
        """エントリが対象とする IP アドレスの総数"""
        if self.entry_type == 'host':
            return 1
        elif self.entry_type == 'subnet':
            try:
                net = ipaddress.IPv4Network(self.value, strict=False)
                return net.num_addresses
            except ValueError:
                return 1
        elif self.entry_type == 'range':
            parts = self.value.split('-', 1)
            if len(parts) == 2:
                try:
                    start = int(ipaddress.IPv4Address(parts[0].strip()))
                    end = int(ipaddress.IPv4Address(parts[1].strip()))
                    return max(1, end - start + 1)
                except ValueError:
                    pass
        return 1


@dataclass
class ServiceEntry:
    """サービスエントリ (protocol [direction] [operator port])"""
    protocol: str
    direction: str = ''   # 'source' | 'destination' | ''
    operator: str = ''    # 'eq' | 'gt' | 'lt' | 'neq' | 'range' | ''
    port: str = ''        # ポート番号 or サービス名

    def __str__(self) -> str:
        parts = [self.protocol]
        if self.direction:
            parts.append(self.direction)
        if self.operator:
            parts.append(self.operator)
        if self.port:
            parts.append(self.port)
        return ' '.join(parts)


@dataclass
class NetworkObject:
    """object network <name>"""
    name: str
    entries: List[NetworkEntry] = field(default_factory=list)

    @property
    def ip_count(self) -> int:
        """オブジェクトが対象とする IP アドレスの総数"""
        return sum(e.ip_count for e in self.entries)

    @property
    def entry_count(self) -> int:
        """ACE 算出に使うエントリ数 (行数)"""
        return max(1, len(self.entries))


@dataclass
class ServiceObject:
    """object service <name>"""
    name: str
    entries: List[ServiceEntry] = field(default_factory=list)

    @property
    def service_count(self) -> int:
        return max(1, len(self.entries))


@dataclass
class NetworkGroup:
    """object-group network <name>"""
    name: str
    inline_entries: List[NetworkEntry] = field(default_factory=list)
    network_objects: List[str] = field(default_factory=list)   # object 参照
    group_objects: List[str] = field(default_factory=list)     # group-object 参照


@dataclass
class ServiceGroup:
    """object-group service <name>"""
    name: str
    inline_entries: List[ServiceEntry] = field(default_factory=list)
    service_objects: List[str] = field(default_factory=list)   # object 参照
    group_objects: List[str] = field(default_factory=list)     # group-object 参照


@dataclass
class ACLEntry:
    """access-list の 1 エントリ"""
    acl_name: str
    sequence: Optional[int]
    action: str          # 'permit' | 'deny'
    protocol: str        # 'tcp' | 'udp' | 'ip' | 'icmp' | 'object-group <name>' など
    src_type: str        # 'any' | 'object' | 'object-group' | 'host' | 'network'
    src: str
    dst_type: str
    dst: str
    is_protocol_group: bool = False
    protocol_group: Optional[str] = None


# ---------------------------------------------------------------------------
# パーサー本体
# ---------------------------------------------------------------------------

class FirepowerConfigParser:
    """Cisco Firepower/ASA コンフィグを解析するパーサー"""

    def __init__(self):
        self.network_objects: Dict[str, NetworkObject] = {}
        self.service_objects: Dict[str, ServiceObject] = {}
        self.network_groups: Dict[str, NetworkGroup] = {}
        self.service_groups: Dict[str, ServiceGroup] = {}
        self.acls: Dict[str, List[ACLEntry]] = {}

        self._ctx: Optional[str] = None   # 現在のコンテキスト
        self._obj = None                  # 現在処理中のオブジェクト

    # ------------------------------------------------------------------
    # パース エントリポイント
    # ------------------------------------------------------------------

    def parse_file(self, filename: str) -> None:
        with open(filename, 'r', encoding='utf-8') as f:
            self.parse(f.read())

    def parse(self, config_text: str) -> None:
        for line in config_text.splitlines():
            raw = line.rstrip()
            stripped = raw.lstrip()

            if not stripped or stripped.startswith('!'):
                # 空行・コメントはコンテキストを終了
                self._ctx = None
                self._obj = None
                continue

            # インデントがある行 → 現在コンテキストの子行
            if (raw.startswith(' ') or raw.startswith('\t')) and self._ctx:
                self._parse_child(stripped)
                continue

            # トップレベル行
            self._ctx = None
            self._obj = None
            self._parse_top(stripped)

    # ------------------------------------------------------------------
    # トップレベル行の解析
    # ------------------------------------------------------------------

    def _parse_top(self, line: str) -> None:
        # object network <name>
        m = re.match(r'^object\s+network\s+(\S+)$', line)
        if m:
            name = m.group(1)
            obj = NetworkObject(name=name)
            self.network_objects[name] = obj
            self._ctx = 'network_object'
            self._obj = obj
            return

        # object service <name>
        m = re.match(r'^object\s+service\s+(\S+)$', line)
        if m:
            name = m.group(1)
            obj = ServiceObject(name=name)
            self.service_objects[name] = obj
            self._ctx = 'service_object'
            self._obj = obj
            return

        # object-group network <name>
        m = re.match(r'^object-group\s+network\s+(\S+)$', line)
        if m:
            name = m.group(1)
            grp = NetworkGroup(name=name)
            self.network_groups[name] = grp
            self._ctx = 'network_group'
            self._obj = grp
            return

        # object-group service <name> [tcp|udp|tcp-udp]
        m = re.match(r'^object-group\s+service\s+(\S+)(?:\s+\S+)?$', line)
        if m:
            name = m.group(1)
            grp = ServiceGroup(name=name)
            self.service_groups[name] = grp
            self._ctx = 'service_group'
            self._obj = grp
            return

        # access-list <name> extended ...
        m = re.match(r'^access-list\s+(\S+)\s+extended\s+(.+)$', line)
        if m:
            acl_name = m.group(1)
            rest = m.group(2)
            entry = self._parse_ace(acl_name, rest)
            if entry:
                self.acls.setdefault(acl_name, []).append(entry)

    # ------------------------------------------------------------------
    # 子行 (インデントあり) の解析
    # ------------------------------------------------------------------

    def _parse_child(self, line: str) -> None:
        if self._ctx == 'network_object':
            self._parse_network_object_child(line)
        elif self._ctx == 'service_object':
            self._parse_service_object_child(line)
        elif self._ctx == 'network_group':
            self._parse_network_group_child(line)
        elif self._ctx == 'service_group':
            self._parse_service_group_child(line)

    def _parse_network_object_child(self, line: str) -> None:
        obj: NetworkObject = self._obj
        # subnet <ip> <mask>
        m = re.match(r'^subnet\s+(\S+)\s+(\S+)$', line)
        if m:
            try:
                net = ipaddress.IPv4Network(f'{m.group(1)}/{m.group(2)}', strict=False)
                obj.entries.append(NetworkEntry('subnet', str(net)))
            except ValueError:
                pass
            return
        # host <ip>
        m = re.match(r'^host\s+(\S+)$', line)
        if m:
            obj.entries.append(NetworkEntry('host', m.group(1)))
            return
        # range <ip1> <ip2>
        m = re.match(r'^range\s+(\S+)\s+(\S+)$', line)
        if m:
            obj.entries.append(NetworkEntry('range', f'{m.group(1)}-{m.group(2)}'))
            return
        # <ip>/<prefix> (CIDR 表記)
        m = re.match(r'^(\d+\.\d+\.\d+\.\d+/\d+)$', line)
        if m:
            try:
                net = ipaddress.IPv4Network(m.group(1), strict=False)
                obj.entries.append(NetworkEntry('subnet', str(net)))
            except ValueError:
                pass

    def _parse_service_object_child(self, line: str) -> None:
        obj: ServiceObject = self._obj
        m = re.match(r'^service\s+(.+)$', line)
        if m:
            obj.entries.append(_parse_service_spec(m.group(1)))

    def _parse_network_group_child(self, line: str) -> None:
        grp: NetworkGroup = self._obj
        # network-object host <ip>
        m = re.match(r'^network-object\s+host\s+(\S+)$', line)
        if m:
            grp.inline_entries.append(NetworkEntry('host', m.group(1)))
            return
        # network-object <ip> <mask>
        m = re.match(r'^network-object\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)$', line)
        if m:
            try:
                net = ipaddress.IPv4Network(f'{m.group(1)}/{m.group(2)}', strict=False)
                grp.inline_entries.append(NetworkEntry('subnet', str(net)))
            except ValueError:
                pass
            return
        # network-object object <name>
        m = re.match(r'^network-object\s+object\s+(\S+)$', line)
        if m:
            grp.network_objects.append(m.group(1))
            return
        # group-object <name>
        m = re.match(r'^group-object\s+(\S+)$', line)
        if m:
            grp.group_objects.append(m.group(1))

    def _parse_service_group_child(self, line: str) -> None:
        grp: ServiceGroup = self._obj
        # service-object object <name>
        m = re.match(r'^service-object\s+object\s+(\S+)$', line)
        if m:
            grp.service_objects.append(m.group(1))
            return
        # service-object <spec...>
        m = re.match(r'^service-object\s+(.+)$', line)
        if m:
            grp.inline_entries.append(_parse_service_spec(m.group(1)))
            return
        # group-object <name>
        m = re.match(r'^group-object\s+(\S+)$', line)
        if m:
            grp.group_objects.append(m.group(1))
            return
        # port-object (object-group service <name> tcp|udp 形式)
        m = re.match(r'^port-object\s+(.+)$', line)
        if m:
            grp.inline_entries.append(_parse_service_spec(m.group(1)))

    # ------------------------------------------------------------------
    # ACE 行の解析
    # ------------------------------------------------------------------

    def _parse_ace(self, acl_name: str, rest: str) -> Optional[ACLEntry]:
        tokens = rest.split()
        i = 0

        # 任意のシーケンス番号
        sequence = None
        if i < len(tokens) and tokens[i].isdigit():
            sequence = int(tokens[i])
            i += 1

        if i >= len(tokens):
            return None

        # permit / deny
        action = tokens[i]
        i += 1

        if i >= len(tokens):
            return None

        # プロトコル or object-group
        is_protocol_group = False
        protocol_group = None
        if tokens[i] == 'object-group':
            is_protocol_group = True
            i += 1
            protocol_group = tokens[i]
            i += 1
            protocol = f'object-group {protocol_group}'
        elif tokens[i] == 'object':
            i += 1
            protocol_group = tokens[i]
            i += 1
            is_protocol_group = True
            protocol = f'object {protocol_group}'
        else:
            protocol = tokens[i]
            i += 1

        # 送信元アドレス
        src_type, src, i = _parse_address_tokens(tokens, i)
        # 宛先アドレス
        dst_type, dst, i = _parse_address_tokens(tokens, i)

        return ACLEntry(
            acl_name=acl_name,
            sequence=sequence,
            action=action,
            protocol=protocol,
            src_type=src_type,
            src=src,
            dst_type=dst_type,
            dst=dst,
            is_protocol_group=is_protocol_group,
            protocol_group=protocol_group,
        )

    # ------------------------------------------------------------------
    # IP アドレス数の集計
    # ------------------------------------------------------------------

    def get_network_object_ip_count(self, name: str, _visited: Optional[set] = None) -> int:
        """network object の IP アドレス総数"""
        if name in self.network_objects:
            return self.network_objects[name].ip_count
        return 0

    def get_network_group_ip_count(self, name: str, _visited: Optional[set] = None) -> int:
        """network object-group の IP アドレス総数 (再帰)"""
        visited = _visited or set()
        if name in visited:
            return 0
        visited.add(name)

        if name not in self.network_groups:
            return 0
        grp = self.network_groups[name]
        count = sum(e.ip_count for e in grp.inline_entries)
        for obj_name in grp.network_objects:
            count += self.get_network_object_ip_count(obj_name)
        for grp_name in grp.group_objects:
            count += self.get_network_group_ip_count(grp_name, visited.copy())
        return count

    def get_ip_count(self, addr_type: str, name: str) -> int:
        """アドレス指定の IP アドレス総数"""
        if addr_type == 'any':
            return 2 ** 32
        elif addr_type == 'object':
            return self.get_network_object_ip_count(name)
        elif addr_type == 'object-group':
            return self.get_network_group_ip_count(name)
        elif addr_type == 'host':
            return 1
        elif addr_type == 'network':
            try:
                return ipaddress.IPv4Network(name, strict=False).num_addresses
            except ValueError:
                return 0
        return 0

    # ------------------------------------------------------------------
    # ACE 計算用エントリ数の集計
    # ------------------------------------------------------------------

    def get_network_object_entry_count(self, name: str) -> int:
        """network object のエントリ数"""
        if name in self.network_objects:
            return self.network_objects[name].entry_count
        return 1

    def get_network_group_entry_count(self, name: str, _visited: Optional[set] = None) -> int:
        """network object-group のエントリ数 (再帰)"""
        visited = _visited or set()
        if name in visited:
            return 0
        visited.add(name)

        if name not in self.network_groups:
            return 1
        grp = self.network_groups[name]
        count = len(grp.inline_entries)
        for obj_name in grp.network_objects:
            count += self.get_network_object_entry_count(obj_name)
        for grp_name in grp.group_objects:
            count += self.get_network_group_entry_count(grp_name, visited.copy())
        return max(1, count)

    def get_service_group_entry_count(self, name: str, _visited: Optional[set] = None) -> int:
        """service object-group のエントリ数 (再帰)"""
        visited = _visited or set()
        if name in visited:
            return 0
        visited.add(name)

        if name not in self.service_groups:
            return 1
        grp = self.service_groups[name]
        count = len(grp.inline_entries)
        for obj_name in grp.service_objects:
            if obj_name in self.service_objects:
                count += self.service_objects[obj_name].service_count
        for grp_name in grp.group_objects:
            count += self.get_service_group_entry_count(grp_name, visited.copy())
        return max(1, count)

    def get_address_entry_count(self, addr_type: str, name: str) -> int:
        """ACE 計算用のアドレスエントリ数"""
        if addr_type == 'any':
            return 1
        elif addr_type == 'object':
            return self.get_network_object_entry_count(name)
        elif addr_type == 'object-group':
            return self.get_network_group_entry_count(name)
        elif addr_type in ('host', 'network'):
            return 1
        return 1

    def get_service_entry_count_by_ref(self, addr_type: str, name: str) -> int:
        """ACE 計算用のサービスエントリ数"""
        if addr_type in ('object', 'object-group'):
            if name in self.service_groups:
                return self.get_service_group_entry_count(name)
            elif name in self.service_objects:
                return self.service_objects[name].service_count
        return 1

    # ------------------------------------------------------------------
    # ACE 数の算出
    # ------------------------------------------------------------------

    def count_aces(self, acl_name: str) -> Dict:
        """
        指定 ACL の展開 ACE 数を算出する。

        ACE 数 = プロトコルエントリ数 × 送信元エントリ数 × 宛先エントリ数

        Returns:
            {
                'total': int,
                'entries': [
                    {
                        'action': str,
                        'protocol': str,
                        'src': str,
                        'dst': str,
                        'protocol_count': int,
                        'src_count': int,
                        'dst_count': int,
                        'ace_count': int,
                    },
                    ...
                ]
            }
        """
        if acl_name not in self.acls:
            return {'total': 0, 'entries': []}

        total = 0
        entries = []

        for ace in self.acls[acl_name]:
            # プロトコルエントリ数
            if ace.is_protocol_group and ace.protocol_group:
                proto_count = self.get_service_entry_count_by_ref(
                    'object-group' if 'object-group' in ace.protocol else 'object',
                    ace.protocol_group
                )
            else:
                proto_count = 1

            src_count = self.get_address_entry_count(ace.src_type, ace.src)
            dst_count = self.get_address_entry_count(ace.dst_type, ace.dst)

            ace_count = proto_count * src_count * dst_count
            total += ace_count

            entries.append({
                'action': ace.action,
                'protocol': ace.protocol,
                'src': f'{ace.src_type}:{ace.src}',
                'dst': f'{ace.dst_type}:{ace.dst}',
                'protocol_count': proto_count,
                'src_count': src_count,
                'dst_count': dst_count,
                'ace_count': ace_count,
            })

        return {'total': total, 'entries': entries}

    # ------------------------------------------------------------------
    # サマリ表示
    # ------------------------------------------------------------------

    def get_ip_count_dict(self) -> Dict[str, Dict[str, int]]:
        """
        全オブジェクト・グループの IP アドレス数を辞書で返す。

        Returns:
            {
                'network_objects': {name: ip_count, ...},
                'network_groups':  {name: ip_count, ...},
            }
        """
        return {
            'network_objects': {
                name: obj.ip_count for name, obj in self.network_objects.items()
            },
            'network_groups': {
                name: self.get_network_group_ip_count(name)
                for name in self.network_groups
            },
        }

    def print_summary(self) -> None:
        """解析結果のサマリを標準出力に表示する"""
        SEP = '-' * 60

        print(SEP)
        print('【Network Objects】')
        for name, obj in self.network_objects.items():
            print(f'  {name}: {obj.ip_count} IPs, {obj.entry_count} entries')

        print(SEP)
        print('【Service Objects】')
        for name, obj in self.service_objects.items():
            print(f'  {name}: {obj.service_count} services')

        print(SEP)
        print('【Network Object-Groups】')
        for name in self.network_groups:
            ip_count = self.get_network_group_ip_count(name)
            entry_count = self.get_network_group_entry_count(name)
            print(f'  {name}: {ip_count} IPs, {entry_count} entries')

        print(SEP)
        print('【Service Object-Groups】')
        for name in self.service_groups:
            count = self.get_service_group_entry_count(name)
            print(f'  {name}: {count} services')

        print(SEP)
        print('【ACLs - ACE Count】')
        for acl_name in self.acls:
            result = self.count_aces(acl_name)
            print(f'\n  ACL: {acl_name}  (合計 ACE 数: {result["total"]})')
            for e in result['entries']:
                print(
                    f'    [{e["action"]}] {e["protocol"]}'
                    f'  src={e["src"]}({e["src_count"]})'
                    f'  dst={e["dst"]}({e["dst_count"]})'
                    f'  proto={e["protocol_count"]}'
                    f'  => {e["ace_count"]} ACEs'
                )
        print(SEP)


# ---------------------------------------------------------------------------
# モジュールレベルのユーティリティ関数
# ---------------------------------------------------------------------------

def _parse_service_spec(spec: str) -> ServiceEntry:
    """サービス仕様文字列を ServiceEntry に変換する"""
    parts = spec.split()
    if not parts:
        return ServiceEntry(protocol='ip')

    protocol = parts[0]
    direction = ''
    operator = ''
    port = ''

    i = 1
    if i < len(parts) and parts[i] in ('source', 'destination'):
        direction = parts[i]
        i += 1
    if i < len(parts) and parts[i] in ('eq', 'gt', 'lt', 'neq', 'range'):
        operator = parts[i]
        i += 1
        if operator == 'range' and i + 1 < len(parts):
            port = f'{parts[i]}-{parts[i + 1]}'
        elif i < len(parts):
            port = parts[i]

    return ServiceEntry(protocol=protocol, direction=direction, operator=operator, port=port)


def _parse_address_tokens(tokens: List[str], i: int) -> Tuple[str, str, int]:
    """
    トークンリストの位置 i からアドレス指定を読み取り (type, value, 次の位置) を返す。

    対応形式:
      any / any4 / any6
      host <ip>
      <ip> <mask>
      object <name>
      object-group <name>
    """
    if i >= len(tokens):
        return ('any', 'any', i)

    t = tokens[i]

    if t in ('any', 'any4', 'any6'):
        return ('any', t, i + 1)

    if t == 'object-group':
        if i + 1 < len(tokens):
            return ('object-group', tokens[i + 1], i + 2)
        return ('any', 'any', i + 1)

    if t == 'object':
        if i + 1 < len(tokens):
            return ('object', tokens[i + 1], i + 2)
        return ('any', 'any', i + 1)

    if t == 'host':
        if i + 1 < len(tokens):
            return ('host', tokens[i + 1], i + 2)
        return ('host', 'unknown', i + 1)

    # <ip> <mask> 形式
    if (re.match(r'^\d+\.\d+\.\d+\.\d+$', t)
            and i + 1 < len(tokens)
            and re.match(r'^\d+\.\d+\.\d+\.\d+$', tokens[i + 1])):
        try:
            net = ipaddress.IPv4Network(f'{t}/{tokens[i + 1]}', strict=False)
            return ('network', str(net), i + 2)
        except ValueError:
            pass

    return ('any', 'any', i + 1)
