export type UserRole = 'admin' | 'analyst' | 'auditor';

export interface UserProfile {
  username: string;
  role: UserRole;
  full_name: string;
  permissions: string[];
  mfa_enabled?: boolean;
}

export type PageId =
  | 'overview'
  | 'ids'
  | 'pcap'
  | 'siem'
  | 'scanner'
  | 'crypto'
  | 'aws'
  | 'access';

export interface AlertItem {
  alert_id: string;
  engine: 'suricata' | 'snort' | string;
  rule_id: string;
  sid: string;
  signature: string;
  classtype: string;
  severity: string;
  status: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number | null;
  protocol: string;
  pcap_id: string;
  pcap_filename: string;
  matched_packet_nos: number[];
  match_count: number;
  target_instance_id: string | null;
  target_instance_name: string | null;
  notes: { author: string; text: string; timestamp: string }[];
  eve_json: Record<string, unknown>;
  created_at: string;
}

export interface PcapRecord {
  pcap_id: string;
  filename: string;
  scenario: string;
  description: string;
  packet_count: number;
  size_bytes: number;
  created_at: string;
  created_by: string;
  s3_key: string | null;
}

export interface PacketRow {
  no: number;
  timestamp: number;
  relative_time: number;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  tcp_flags: string;
  length: number;
  info: string;
  payload_text: string;
  layers: { name: string; fields: Record<string, unknown> }[];
  hex_dump: string[];
}

export interface Ec2Instance {
  instance_id: string;
  name: string;
  private_ip: string;
  public_ip: string | null;
  instance_type: string;
  vpc_id: string;
  subnet_id: string;
  state: 'running' | 'quarantined' | string;
  os: string;
  security_groups: string[];
  open_ports: { port: number; proto: string; service: string; banner: string }[];
  tags: Record<string, string>;
  cves: string[];
  quarantine_reason?: string | null;
}
