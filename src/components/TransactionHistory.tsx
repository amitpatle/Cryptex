import { ArrowUpRight, ArrowDownLeft, Clock } from 'lucide-react';
import type { Transaction } from '../types/wallet';

interface TransactionHistoryProps {
  transactions: Transaction[];
}

export function TransactionHistory({ transactions }: TransactionHistoryProps) {
  if (transactions.length === 0) {
    return (
      <div className="bg-white rounded-lg shadow-md p-8 text-center">
        <Clock className="w-12 h-12 text-gray-300 mx-auto mb-3" />
        <p className="text-gray-500">No transactions yet</p>
      </div>
    );
  }

  return (
    <div className="bg-white rounded-lg shadow-md overflow-hidden">
      <div className="px-6 py-4 border-b border-gray-200">
        <h3 className="text-lg font-semibold text-gray-900">Transaction History</h3>
      </div>
      <div className="divide-y divide-gray-200">
        {transactions.map((tx) => (
          <div key={tx.id} className="px-6 py-4 hover:bg-gray-50 transition-colors">
            <div className="flex items-start gap-4">
              <div className={`p-2 rounded-full ${
                tx.type === 'send' ? 'bg-red-100' : 'bg-green-100'
              }`}>
                {tx.type === 'send' ? (
                  <ArrowUpRight className={`w-5 h-5 ${
                    tx.type === 'send' ? 'text-red-600' : 'text-green-600'
                  }`} />
                ) : (
                  <ArrowDownLeft className="w-5 h-5 text-green-600" />
                )}
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between mb-1">
                  <p className="font-medium text-gray-900 capitalize">{tx.type}</p>
                  <p className={`font-semibold ${
                    tx.type === 'send' ? 'text-red-600' : 'text-green-600'
                  }`}>
                    {tx.type === 'send' ? '-' : '+'}{tx.amount.toFixed(4)} ETH
                  </p>
                </div>
                <p className="text-sm text-gray-500 font-mono truncate">
                  {tx.type === 'send' ? 'To: ' : 'From: '}
                  {tx.address.slice(0, 10)}...{tx.address.slice(-8)}
                </p>
                <div className="flex items-center gap-4 mt-2">
                  <p className="text-xs text-gray-400">
                    {new Date(tx.timestamp).toLocaleString()}
                  </p>
                  <span className={`text-xs px-2 py-1 rounded-full ${
                    tx.status === 'completed'
                      ? 'bg-green-100 text-green-800'
                      : tx.status === 'pending'
                      ? 'bg-yellow-100 text-yellow-800'
                      : 'bg-red-100 text-red-800'
                  }`}>
                    {tx.status}
                  </span>
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
