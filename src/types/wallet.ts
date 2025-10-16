export interface Wallet {
  id: string;
  name: string;
  address: string;
  balance: number;
  mnemonic?: string;
  privateKey: string;
  publicKey: string;
  createdAt: Date;
}

export interface Transaction {
  id: string;
  walletId: string;
  type: 'send' | 'receive';
  amount: number;
  address: string;
  timestamp: Date;
  status: 'pending' | 'completed' | 'failed';
  hash?: string;
}
