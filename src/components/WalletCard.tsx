import { Wallet, RefreshCw, Send, Trash2 } from 'lucide-react';
import type { Wallet as WalletType } from '../types/wallet';

interface WalletCardProps {
  wallet: WalletType;
  onRefresh: (wallet: WalletType) => void;
  onSend: (wallet: WalletType) => void;
  onDelete: (id: string) => void;
}

export function WalletCard({ wallet, onRefresh, onSend, onDelete }: WalletCardProps) {
  return (
    <div className="bg-white rounded-lg shadow-md p-6 hover:shadow-lg transition-shadow">
      <div className="flex items-start justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className="bg-blue-100 p-3 rounded-full">
            <Wallet className="w-6 h-6 text-blue-600" />
          </div>
          <div>
            <h3 className="font-semibold text-lg text-gray-800">{wallet.name}</h3>
            <p className="text-sm text-gray-500 font-mono">
              {wallet.address.slice(0, 10)}...{wallet.address.slice(-8)}
            </p>
          </div>
        </div>
        <button
          onClick={() => onDelete(wallet.id)}
          className="text-red-500 hover:text-red-700 transition-colors"
          title="Delete wallet"
        >
          <Trash2 className="w-5 h-5" />
        </button>
      </div>

      <div className="mb-4">
        <p className="text-sm text-gray-600 mb-1">Balance</p>
        <p className="text-2xl font-bold text-gray-900">{wallet.balance.toFixed(4)} ETH</p>
      </div>

      <div className="flex gap-2">
        <button
          onClick={() => onRefresh(wallet)}
          className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-gray-100 text-gray-700 rounded-lg hover:bg-gray-200 transition-colors"
        >
          <RefreshCw className="w-4 h-4" />
          Refresh
        </button>
        <button
          onClick={() => onSend(wallet)}
          className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
        >
          <Send className="w-4 h-4" />
          Send
        </button>
      </div>
    </div>
  );
}
