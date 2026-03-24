import React, { useState, useEffect } from 'react';
import './App.css';

/**
 * ROBUST UTILITY FUNCTIONS FOR AES-256-GCM
 */

function bufferToBase64(buffer) {
  return btoa(String.fromCharCode.apply(null, new Uint8Array(buffer)));
}

function base64ToBuffer(base64) {
  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes.buffer;
}

// Generate a session-specific ID based on the Master Key 
// to identify the "owner" without storing the plain key
async function getAdminId(masterKey) {
  const encoder = new TextEncoder();
  const data = encoder.encode(masterKey + "salt-for-id");
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return bufferToBase64(hashBuffer);
}

async function deriveKey(masterKey) {
  const encoder = new TextEncoder();
  const passwordKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(masterKey),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  const salt = encoder.encode('it-dean-office-salt-v2');
  return await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: 100000,
      hash: 'SHA-256'
    },
    passwordKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptData(text, masterKey) {
  const key = await deriveKey(masterKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encodedData = new TextEncoder().encode(text);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, encodedData);
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return bufferToBase64(combined.buffer);
}

async function decryptData(base64Data, masterKey) {
  try {
    const key = await deriveKey(masterKey);
    const combined = new Uint8Array(base64ToBuffer(base64Data));
    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);
    const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ciphertext);
    return new TextDecoder().decode(decrypted);
  } catch (err) {
    throw new Error("DECRYPT_FAILED");
  }
}

export default function App() {
  const [appointments, setAppointments] = useState([]);
  const [masterKey, setMasterKey] = useState('');
  const [currentAdminId, setCurrentAdminId] = useState('');
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [studentName, setStudentName] = useState('');
  const [rawDate, setRawDate] = useState('');
  const [rawReason, setRawReason] = useState('');
  const [error, setError] = useState('');
  const [decryptedList, setDecryptedList] = useState({});

  const handleLogin = async () => {
    if (masterKey.length < 4) {
      setError("Master Key must be at least 4 characters.");
      return;
    }
    const adminId = await getAdminId(masterKey);
    setCurrentAdminId(adminId);
    setIsAuthenticated(true);
    setError("");
  };

  const handleAddAppointment = async (e) => {
    e.preventDefault();
    try {
      const encryptedDate = await encryptData(rawDate, masterKey);
      const encryptedReason = await encryptData(rawReason, masterKey);
      
      const newApp = {
        id: crypto.randomUUID(),
        studentName,
        encryptedDate,
        encryptedReason,
        createdAt: new Date().toLocaleString(),
        createdBy: currentAdminId // Track which admin created this
      };
      
      setAppointments([...appointments, newApp]);
      setStudentName(''); setRawDate(''); setRawReason(''); setError('');
    } catch (err) {
      setError("Encryption failed.");
    }
  };

  const toggleDecrypt = async (app) => {
    // Clear any previous error before attempting
    setError("");
    
    if (decryptedList[app.id]) {
      const newMap = { ...decryptedList };
      delete newMap[app.id];
      setDecryptedList(newMap);
      return;
    }
    try {
      const date = await decryptData(app.encryptedDate, masterKey);
      const reason = await decryptData(app.encryptedReason, masterKey);
      setDecryptedList({ ...decryptedList, [app.id]: { date, reason } });
    } catch (err) {
      setError("Decryption failed! The key might be incorrect.");
    }
  };

  if (!isAuthenticated) {
    return (
      <div className="min-h-screen bg-slate-100 flex items-center justify-center p-4">
        <div className="bg-white p-8 rounded-2xl shadow-2xl max-w-sm w-full border border-slate-200">
          <div className="flex justify-center mb-6">
            <div className="bg-blue-600 p-4 rounded-full shadow-lg shadow-blue-200">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-8 h-8 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></svg>
            </div>
          </div>
          <h1 className="text-2xl font-bold text-center text-slate-800 mb-2">IT Dean Portal</h1>
          <p className="text-slate-500 text-center text-sm mb-6">Secure Appointment Management</p>
          <input 
            type="password" 
            placeholder="Master Admin Key"
            className="w-full p-3 bg-white text-slate-900 border border-slate-300 rounded-lg mb-4 focus:ring-2 focus:ring-blue-500 outline-none transition-all"
            value={masterKey}
            onChange={(e) => setMasterKey(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleLogin()}
          />
          <button onClick={handleLogin} className="w-full bg-blue-600 hover:bg-blue-700 text-white py-3 rounded-xl font-bold transition-transform active:scale-95 shadow-lg shadow-blue-100">Access Portal</button>
          {error && <p className="text-red-500 text-xs mt-3 text-center font-medium">⚠️ {error}</p>}
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 p-4 md:p-8 text-slate-900">
      <div className="max-w-5xl mx-auto">
        <div className="flex flex-col md:flex-row justify-between items-center mb-10 gap-4">
          <div>
            <h1 className="text-3xl font-extrabold text-slate-800 flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-8 h-8 text-blue-600" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg>
              CIT DEAN APPOINTMENT
            </h1>
            <p className="text-slate-500 text-sm">Authenticated as Admin Session</p>
          </div>
          <button onClick={() => { setIsAuthenticated(false); setMasterKey(''); }} className="bg-white border border-slate-200 text-red-500 font-bold px-4 py-2 rounded-lg hover:bg-red-50 transition-colors shadow-sm">Logout Session</button>
        </div>

        <div className="grid lg:grid-cols-5 gap-8">
          <form onSubmit={handleAddAppointment} className="lg:col-span-2 bg-white p-6 rounded-2xl shadow-sm border border-slate-200 space-y-5 h-fit">
            <h2 className="text-lg font-bold text-slate-800 flex items-center gap-2">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-blue-500" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" /></svg>
              New Appointment
            </h2>
            
            <div>
              <label className="block text-sm font-semibold text-slate-600 mb-1 ml-1">Student Name</label>
              <input type="text" placeholder="Full Name" required className="w-full p-3 bg-white text-slate-900 border border-slate-200 rounded-xl focus:ring-2 focus:ring-blue-500 outline-none" value={studentName} onChange={e => setStudentName(e.target.value)} />
            </div>

            <div>
              <label className="block text-sm font-semibold text-slate-600 mb-1 ml-1">Date & Time</label>
              <input 
                type="datetime-local" 
                required 
                className="w-full p-3 bg-white text-slate-900 border border-slate-200 rounded-xl focus:ring-2 focus:ring-blue-500 outline-none block appearance-none" 
                style={{ colorScheme: 'light' }}
                value={rawDate} 
                onChange={e => setRawDate(e.target.value)} 
              />
            </div>

            <div>
              <label className="block text-sm font-semibold text-slate-600 mb-1 ml-1">Reason (to be encrypted)</label>
              <textarea placeholder="Purpose of meeting..." rows="4" required className="w-full p-3 bg-white text-slate-900 border border-slate-200 rounded-xl focus:ring-2 focus:ring-blue-500 outline-none resize-none" value={rawReason} onChange={e => setRawReason(e.target.value)} />
            </div>

            <button className="w-full bg-slate-900 hover:bg-black text-white py-3 rounded-xl font-bold flex items-center justify-center gap-2 shadow-lg transition-all active:scale-95">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></svg>
              Secure & Save
            </button>
            {error && <p className="text-red-500 text-xs font-bold text-center">! {error}</p>}
          </form>

          <div className="lg:col-span-3 space-y-4">
            <h2 className="text-lg font-bold text-slate-800">Protected Records ({appointments.length})</h2>
            
            {/* Added a centralized error alert for decryption failures in the list view */}
            {error && error.includes("Decryption failed") && (
              <div className="bg-red-50 border border-red-200 text-red-700 px-4 py-3 rounded-xl flex items-center gap-3 animate-pulse">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" /></svg>
                <span className="text-sm font-bold">{error}</span>
              </div>
            )}

            {appointments.length === 0 ? (
              <div className="bg-white p-12 rounded-2xl border-2 border-dashed border-slate-200 text-center text-slate-400">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-12 h-12 mx-auto mb-3 opacity-20" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" /></svg>
                <p className="font-medium italic">No active records for this session.</p>
              </div>
            ) : (
              appointments.map(app => (
                <div key={app.id} className="bg-white p-5 rounded-2xl border border-slate-200 shadow-sm hover:border-blue-300 transition-all group">
                  <div className="flex justify-between items-start mb-4">
                    <div className="flex items-center gap-3">
                      <div className="w-10 h-10 bg-slate-100 rounded-full flex items-center justify-center font-bold text-slate-600 border border-slate-200 group-hover:bg-blue-50 group-hover:text-blue-600 group-hover:border-blue-100 transition-colors">
                        {app.studentName.charAt(0).toUpperCase()}
                      </div>
                      <div>
                        <h3 className="font-bold text-slate-800">{app.studentName}</h3>
                        <p className="text-[10px] text-slate-400 font-mono tracking-tighter">UID: {app.id.substring(0, 13)}</p>
                      </div>
                    </div>
                    
                    {app.createdBy === currentAdminId && (
                      <button 
                        onClick={() => setAppointments(appointments.filter(a => a.id !== app.id))} 
                        className="text-slate-300 hover:text-red-500 transition-colors p-1"
                        title="Only the creator can delete this record"
                      >
                        <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" /></svg>
                      </button>
                    )}
                  </div>
                  
                  <div className="space-y-3 bg-slate-50 p-4 rounded-xl border border-slate-100">
                    <div>
                      <span className="text-[10px] uppercase font-bold text-slate-400 block mb-1">Appointment Date</span>
                      {decryptedList[app.id] ? (
                        <p className="text-slate-800 font-bold text-sm">{new Date(decryptedList[app.id].date).toLocaleString()}</p>
                      ) : (
                        <p className="text-[9px] font-mono text-slate-400 break-all leading-tight italic">ENCRYPTED_DATA_AES_GCM_BLOB</p>
                      )}
                    </div>
                    <div>
                      <span className="text-[10px] uppercase font-bold text-slate-400 block mb-1">Purpose/Reason</span>
                      {decryptedList[app.id] ? (
                        <p className="text-slate-700 text-sm">{decryptedList[app.id].reason}</p>
                      ) : (
                        <p className="text-[9px] font-mono text-slate-400 break-all leading-tight italic">{app.encryptedReason}</p>
                      )}
                    </div>
                  </div>
                  
                  <div className="mt-4 flex justify-between items-center">
                    <div className="flex flex-col">
                      <span className="text-[10px] text-slate-400 font-medium tracking-tight">Saved: {app.createdAt}</span>
                      {app.createdBy !== currentAdminId && (
                        <span className="text-[9px] text-blue-400 font-bold uppercase mt-1">ReadOnly: Created by other Admin</span>
                      )}
                    </div>
                    <button 
                      onClick={() => toggleDecrypt(app)}
                      className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold transition-all ${
                        decryptedList[app.id] 
                          ? "bg-slate-200 text-slate-700" 
                          : "bg-blue-600 text-white hover:bg-blue-700 shadow-md shadow-blue-100"
                      }`}
                    >
                      {decryptedList[app.id] ? (
                        <><svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></svg> Lock Details</>
                      ) : (
                        <><svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 11V7a4 4 0 118 0m-4 8v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2z" /></svg> Decrypt Details</>
                      )}
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}