import type { Wallet, Transaction } from '../types/wallet';
import * as cryptoApi from './cryptoApi';

const STORAGE_KEY = 'cryptex_wallets';
const TRANSACTIONS_KEY = 'cryptex_transactions';

export const saveWallet = (wallet: Wallet): void => {
  const wallets = getWallets();
  wallets.push(wallet);
  localStorage.setItem(STORAGE_KEY, JSON.stringify(wallets));
};

export const getWallets = (): Wallet[] => {
  const stored = localStorage.getItem(STORAGE_KEY);
  if (!stored) return [];
  return JSON.parse(stored);
};

export const getWalletById = (id: string): Wallet | undefined => {
  const wallets = getWallets();
  return wallets.find(w => w.id === id);
};

export const updateWalletBalance = async (wallet: Wallet): Promise<Wallet> => {
  const balance = await cryptoApi.getWalletBalance();
  const updatedWallet = { ...wallet, balance };

  const wallets = getWallets();
  const index = wallets.findIndex(w => w.id === wallet.id);
  if (index !== -1) {
    wallets[index] = updatedWallet;
    localStorage.setItem(STORAGE_KEY, JSON.stringify(wallets));
  }

  return updatedWallet;
};

export const deleteWallet = (id: string): void => {
  const wallets = getWallets().filter(w => w.id !== id);
  localStorage.setItem(STORAGE_KEY, JSON.stringify(wallets));
};

export const saveTransaction = (transaction: Transaction): void => {
  const transactions = getTransactions();
  transactions.push(transaction);
  localStorage.setItem(TRANSACTIONS_KEY, JSON.stringify(transactions));
};

export const getTransactions = (): Transaction[] => {
  const stored = localStorage.getItem(TRANSACTIONS_KEY);
  if (!stored) return [];
  return JSON.parse(stored);
};

export const getTransactionsByWallet = (walletId: string): Transaction[] => {
  return getTransactions().filter(t => t.walletId === walletId);
};
