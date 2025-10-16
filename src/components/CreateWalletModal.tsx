import { useState } from 'react';
import { X, Plus, Download, Eye, EyeOff, Copy } from 'lucide-react';
import * as cryptoApi from '../services/cryptoApi';
import * as walletService from '../services/walletService';
import type { Wallet } from '../types/wallet';

interface CreateWalletModalProps {
  isOpen: boolean;
  onClose: () => void;
  onWalletCreated: (wallet: Wallet) => void;
}

export function CreateWalletModal({ isOpen, onClose, onWalletCreated }: CreateWalletModalProps) {
  const [mode, setMode] = useState<'create' | 'import'>('create');
  const [name, setName] = useState('');
  const [mnemonic, setMnemonic] = useState('');
  const [showMnemonic, setShowMnemonic] = useState(false);
  const [createdWallet, setCreatedWallet] = useState<Wallet | null>(null);

  if (!isOpen) return null;

  const handleCreate = () => {
    if (!name.trim()) return;
    const wallet = cryptoApi.createWallet(name);
    setCreatedWallet(wallet);
  };

  const handleImport = () => {
    if (!name.trim() || !mnemonic.trim()) return;
    const wallet = cryptoApi.importWallet(name, mnemonic);
    walletService.saveWallet(wallet);
    onWalletCreated(wallet);
    resetAndClose();
  };

  const handleSaveCreatedWallet = () => {
    if (createdWallet) {
      walletService.saveWallet(createdWallet);
      onWalletCreated(createdWallet);
      resetAndClose();
    }
  };

  const resetAndClose = () => {
    setMode('create');
    setName('');
    setMnemonic('');
    setCreatedWallet(null);
    setShowMnemonic(false);
    onClose();
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  if (createdWallet) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className="bg-white rounded-lg max-w-md w-full p-6">
          <div className="flex justify-between items-center mb-4">
            <h2 className="text-xl font-bold text-gray-900">Backup Your Wallet</h2>
            <button onClick={resetAndClose} className="text-gray-500 hover:text-gray-700">
              <X className="w-6 h-6" />
            </button>
          </div>

          <div className="mb-6">
            <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4 mb-4">
              <p className="text-sm text-yellow-800">
                <strong>Important:</strong> Save your recovery phrase in a secure location. You'll need it to restore your wallet.
              </p>
            </div>

            <div className="mb-4">
              <label className="block text-sm font-medium text-gray-700 mb-2">
                Recovery Phrase
              </label>
              <div className="relative">
                <div className={`bg-gray-50 p-4 rounded-lg font-mono text-sm ${!showMnemonic ? 'blur-sm select-none' : ''}`}>
                  {createdWallet.mnemonic}
                </div>
                <button
                  onClick={() => setShowMnemonic(!showMnemonic)}
                  className="absolute top-2 right-2 p-2 text-gray-600 hover:text-gray-800"
                >
                  {showMnemonic ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {showMnemonic && (
              <button
                onClick={() => copyToClipboard(createdWallet.mnemonic || '')}
                className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-gray-100 text-gray-700 rounded-lg hover:bg-gray-200 transition-colors mb-4"
              >
                <Copy className="w-4 h-4" />
                Copy to Clipboard
              </button>
            )}
          </div>

          <button
            onClick={handleSaveCreatedWallet}
            className="w-full px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
          >
            I've Saved My Recovery Phrase
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
      <div className="bg-white rounded-lg max-w-md w-full p-6">
        <div className="flex justify-between items-center mb-4">
          <h2 className="text-xl font-bold text-gray-900">
            {mode === 'create' ? 'Create New Wallet' : 'Import Wallet'}
          </h2>
          <button onClick={resetAndClose} className="text-gray-500 hover:text-gray-700">
            <X className="w-6 h-6" />
          </button>
        </div>

        <div className="flex gap-2 mb-6">
          <button
            onClick={() => setMode('create')}
            className={`flex-1 px-4 py-2 rounded-lg transition-colors ${
              mode === 'create'
                ? 'bg-blue-600 text-white'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
            }`}
          >
            <Plus className="w-4 h-4 inline mr-2" />
            Create
          </button>
          <button
            onClick={() => setMode('import')}
            className={`flex-1 px-4 py-2 rounded-lg transition-colors ${
              mode === 'import'
                ? 'bg-blue-600 text-white'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
            }`}
          >
            <Download className="w-4 h-4 inline mr-2" />
            Import
          </button>
        </div>

        <div className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Wallet Name
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
              placeholder="My Wallet"
            />
          </div>

          {mode === 'import' && (
            <div>
              <label className="block text-sm font-medium text-gray-700 mb-2">
                Recovery Phrase
              </label>
              <textarea
                value={mnemonic}
                onChange={(e) => setMnemonic(e.target.value)}
                className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent font-mono text-sm"
                rows={3}
                placeholder="Enter your 12-word recovery phrase"
              />
            </div>
          )}

          <button
            onClick={mode === 'create' ? handleCreate : handleImport}
            disabled={!name.trim() || (mode === 'import' && !mnemonic.trim())}
            className="w-full px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors disabled:bg-gray-300 disabled:cursor-not-allowed"
          >
            {mode === 'create' ? 'Create Wallet' : 'Import Wallet'}
          </button>
        </div>
      </div>
    </div>
  );
}
