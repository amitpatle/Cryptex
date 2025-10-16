import { useState } from 'react';
import { X, Send, AlertCircle } from 'lucide-react';
import * as cryptoApi from '../services/cryptoApi';
import * as walletService from '../services/walletService';
import type { Wallet } from '../types/wallet';

interface SendModalProps {
  isOpen: boolean;
  wallet: Wallet | null;
  onClose: () => void;
  onTransactionComplete: () => void;
}

export function SendModal({ isOpen, wallet, onClose, onTransactionComplete }: SendModalProps) {
  const [recipient, setRecipient] = useState('');
  const [amount, setAmount] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  if (!isOpen || !wallet) return null;

  const handleSend = async () => {
    setError('');

    if (!recipient.trim()) {
      setError('Please enter a recipient address');
      return;
    }

    if (!recipient.startsWith('0x')) {
      setError('Invalid address format');
      return;
    }

    const amountNum = parseFloat(amount);
    if (isNaN(amountNum) || amountNum <= 0) {
      setError('Please enter a valid amount');
      return;
    }

    if (amountNum > wallet.balance) {
      setError('Insufficient balance');
      return;
    }

    setLoading(true);
    try {
      const transaction = await cryptoApi.sendTransaction(
        wallet.address,
        recipient,
        amountNum
      );

      walletService.saveTransaction(transaction);

      const updatedWallet = {
        ...wallet,
        balance: wallet.balance - amountNum
      };
      const wallets = walletService.getWallets();
      const index = wallets.findIndex(w => w.id === wallet.id);
      if (index !== -1) {
        wallets[index] = updatedWallet;
        localStorage.setItem('cryptex_wallets', JSON.stringify(wallets));
      }

      onTransactionComplete();
      resetAndClose();
    } catch {
      setError('Transaction failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const resetAndClose = () => {
    setRecipient('');
    setAmount('');
    setError('');
    onClose();
  };

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
      <div className="bg-white rounded-lg max-w-md w-full p-6">
        <div className="flex justify-between items-center mb-4">
          <h2 className="text-xl font-bold text-gray-900">Send Crypto</h2>
          <button onClick={resetAndClose} className="text-gray-500 hover:text-gray-700">
            <X className="w-6 h-6" />
          </button>
        </div>

        <div className="mb-6">
          <div className="bg-gray-50 p-4 rounded-lg mb-4">
            <p className="text-sm text-gray-600 mb-1">From</p>
            <p className="font-mono text-sm text-gray-900">
              {wallet.address.slice(0, 10)}...{wallet.address.slice(-8)}
            </p>
            <p className="text-sm text-gray-600 mt-2">
              Available: <span className="font-semibold">{wallet.balance.toFixed(4)} ETH</span>
            </p>
          </div>
        </div>

        <div className="space-y-4 mb-6">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Recipient Address
            </label>
            <input
              type="text"
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent font-mono text-sm"
              placeholder="0x..."
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Amount (ETH)
            </label>
            <input
              type="number"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              step="0.0001"
              min="0"
              max={wallet.balance}
              className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
              placeholder="0.0"
            />
            <button
              onClick={() => setAmount(wallet.balance.toString())}
              className="text-sm text-blue-600 hover:text-blue-700 mt-1"
            >
              Max
            </button>
          </div>
        </div>

        {error && (
          <div className="mb-4 p-4 bg-red-50 border border-red-200 rounded-lg flex items-start gap-2">
            <AlertCircle className="w-5 h-5 text-red-600 flex-shrink-0 mt-0.5" />
            <p className="text-sm text-red-800">{error}</p>
          </div>
        )}

        <div className="flex gap-2">
          <button
            onClick={resetAndClose}
            className="flex-1 px-4 py-2 bg-gray-100 text-gray-700 rounded-lg hover:bg-gray-200 transition-colors"
            disabled={loading}
          >
            Cancel
          </button>
          <button
            onClick={handleSend}
            disabled={loading || !recipient || !amount}
            className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors disabled:bg-gray-300 disabled:cursor-not-allowed"
          >
            <Send className="w-4 h-4" />
            {loading ? 'Sending...' : 'Send'}
          </button>
        </div>
      </div>
    </div>
  );
}
