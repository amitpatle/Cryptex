import { useState, useEffect } from 'react';
import { Plus, Wallet as WalletIcon } from 'lucide-react';
import { WalletCard } from './components/WalletCard';
import { CreateWalletModal } from './components/CreateWalletModal';
import { SendModal } from './components/SendModal';
import { TransactionHistory } from './components/TransactionHistory';
import * as walletService from './services/walletService';
import type { Wallet, Transaction } from './types/wallet';

function App() {
  const [wallets, setWallets] = useState<Wallet[]>([]);
  const [transactions, setTransactions] = useState<Transaction[]>([]);
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [isSendModalOpen, setIsSendModalOpen] = useState(false);
  const [selectedWallet, setSelectedWallet] = useState<Wallet | null>(null);

  useEffect(() => {
    loadWallets();
    loadTransactions();
  }, []);

  const loadWallets = () => {
    const loadedWallets = walletService.getWallets();
    setWallets(loadedWallets);
  };

  const loadTransactions = () => {
    const loadedTransactions = walletService.getTransactions();
    setTransactions(loadedTransactions);
  };

  const handleWalletCreated = () => {
    loadWallets();
  };

  const handleRefresh = async (wallet: Wallet) => {
    await walletService.updateWalletBalance(wallet);
    loadWallets();
  };

  const handleSend = (wallet: Wallet) => {
    setSelectedWallet(wallet);
    setIsSendModalOpen(true);
  };

  const handleDelete = (id: string) => {
    if (confirm('Are you sure you want to delete this wallet?')) {
      walletService.deleteWallet(id);
      loadWallets();
    }
  };

  const handleTransactionComplete = () => {
    loadWallets();
    loadTransactions();
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 to-indigo-100">
      <div className="container mx-auto px-4 py-8">
        <header className="mb-8">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="bg-blue-600 p-3 rounded-xl shadow-lg">
                <WalletIcon className="w-8 h-8 text-white" />
              </div>
              <div>
                <h1 className="text-3xl font-bold text-gray-900">Cryptex Wallet</h1>
                <p className="text-gray-600">Secure cryptocurrency management</p>
              </div>
            </div>
            <button
              onClick={() => setIsCreateModalOpen(true)}
              className="flex items-center gap-2 px-6 py-3 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors shadow-md hover:shadow-lg"
            >
              <Plus className="w-5 h-5" />
              New Wallet
            </button>
          </div>
        </header>

        {wallets.length === 0 ? (
          <div className="bg-white rounded-lg shadow-md p-12 text-center">
            <WalletIcon className="w-16 h-16 text-gray-300 mx-auto mb-4" />
            <h2 className="text-xl font-semibold text-gray-900 mb-2">No Wallets Yet</h2>
            <p className="text-gray-600 mb-6">Create your first wallet to get started</p>
            <button
              onClick={() => setIsCreateModalOpen(true)}
              className="px-6 py-3 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
            >
              Create Wallet
            </button>
          </div>
        ) : (
          <>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 mb-8">
              {wallets.map((wallet) => (
                <WalletCard
                  key={wallet.id}
                  wallet={wallet}
                  onRefresh={handleRefresh}
                  onSend={handleSend}
                  onDelete={handleDelete}
                />
              ))}
            </div>

            <TransactionHistory transactions={transactions} />
          </>
        )}
      </div>

      <CreateWalletModal
        isOpen={isCreateModalOpen}
        onClose={() => setIsCreateModalOpen(false)}
        onWalletCreated={handleWalletCreated}
      />

      <SendModal
        isOpen={isSendModalOpen}
        wallet={selectedWallet}
        onClose={() => setIsSendModalOpen(false)}
        onTransactionComplete={handleTransactionComplete}
      />
    </div>
  );
}

export default App;
