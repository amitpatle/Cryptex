import type { Wallet, Transaction } from '../types/wallet';

const generateKeyPair = (): { publicKey: string; privateKey: string } => {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  const privateKey = Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
  const publicKey = Array.from(array.slice(0, 20), byte => byte.toString(16).padStart(2, '0')).join('');
  return { publicKey, privateKey };
};

const generateAddress = (publicKey: string): string => {
  return '0x' + publicKey.slice(0, 40);
};

const generateMnemonic = (): string => {
  const words = [
    'abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb', 'abstract',
    'absurd', 'abuse', 'access', 'accident', 'account', 'accuse', 'achieve', 'acid',
    'acoustic', 'acquire', 'across', 'act', 'action', 'actor', 'actress', 'actual'
  ];

  const mnemonic: string[] = [];
  for (let i = 0; i < 12; i++) {
    const randomIndex = Math.floor(Math.random() * words.length);
    mnemonic.push(words[randomIndex]);
  }
  return mnemonic.join(' ');
};

export const createWallet = (name: string): Wallet => {
  const { publicKey, privateKey } = generateKeyPair();
  const address = generateAddress(publicKey);
  const mnemonic = generateMnemonic();

  return {
    id: crypto.randomUUID(),
    name,
    address,
    balance: 0,
    mnemonic,
    privateKey,
    publicKey,
    createdAt: new Date()
  };
};

export const importWallet = (name: string, mnemonic: string): Wallet => {
  const { publicKey, privateKey } = generateKeyPair();
  const address = generateAddress(publicKey);

  return {
    id: crypto.randomUUID(),
    name,
    address,
    balance: 0,
    mnemonic,
    privateKey,
    publicKey,
    createdAt: new Date()
  };
};

export const getWalletBalance = async (): Promise<number> => {
  await new Promise(resolve => setTimeout(resolve, 500));
  return Math.random() * 10;
};

export const sendTransaction = async (
  from: string,
  to: string,
  amount: number
): Promise<Transaction> => {
  await new Promise(resolve => setTimeout(resolve, 1000));

  return {
    id: crypto.randomUUID(),
    walletId: from,
    type: 'send',
    amount,
    address: to,
    timestamp: new Date(),
    status: 'completed',
    hash: '0x' + Array.from({ length: 64 }, () =>
      Math.floor(Math.random() * 16).toString(16)
    ).join('')
  };
};

export const getTransactionHistory = async (): Promise<Transaction[]> => {
  await new Promise(resolve => setTimeout(resolve, 500));
  return [];
};
