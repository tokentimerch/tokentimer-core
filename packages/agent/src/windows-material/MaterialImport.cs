using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace TokenTimer {
  // Shared-material import is deliberately separate from CNG enrollment.
  // No existing local-key/non-exportable enrollment code is changed.
  public static class MaterialImport {
    // Fixed diagnostic vocabulary only; never certificate/key/config values.
    public static string FailureStage = "input";
    [StructLayout(LayoutKind.Sequential)] struct Blob { public int Size; public IntPtr Data; }
    [DllImport("crypt32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr PFXImportCertStore(ref Blob blob, string password, uint flags);
    [DllImport("crypt32.dll")] static extern bool CertCloseStore(IntPtr store, uint flags);
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct KeyName { public string Name; public string Algorithm; public uint LegacyKeySpec; public uint Flags; }
    [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)]
    static extern int NCryptOpenStorageProvider(out SafeNCryptProviderHandle provider, string name, uint flags);
    [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)]
    static extern int NCryptEnumKeys(SafeNCryptProviderHandle provider, string scope, out IntPtr key, ref IntPtr state, uint flags);
    [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)]
    static extern int NCryptOpenKey(SafeNCryptProviderHandle provider, out SafeNCryptKeyHandle key, string name, uint legacyKeySpec, uint flags);
    [DllImport("ncrypt.dll")] static extern int NCryptFreeBuffer(IntPtr buffer);

    static X509Certificate2 Find(X509Store store, string thumbprint) {
      X509Certificate2 found = null;
      foreach (var cert in store.Certificates) {
        if (String.Equals(cert.Thumbprint,thumbprint,StringComparison.OrdinalIgnoreCase)) {
          if (found != null) throw new CryptographicException();
          found = cert;
        }
      }
      return found;
    }
    static CngKey Key(X509Certificate2 cert) {
      var rsa = cert.GetRSAPrivateKey() as RSACng;
      if (rsa != null) { using(rsa) return Duplicate(rsa.Key); }
      var ec = cert.GetECDsaPrivateKey() as ECDsaCng;
      if (ec != null) { using(ec) return Duplicate(ec.Key); }
      throw new CryptographicException();
    }
    static CngKey Duplicate(CngKey key) {
      // RSACng/ECDsaCng own and dispose their Key. Keep an independently
      // duplicated native handle before disposing the algorithm wrapper.
      using(var handle=key.Handle) return CngKey.Open(handle,key.IsEphemeral?CngKeyHandleOpenOptions.EphemeralKey:CngKeyHandleOpenOptions.None);
    }
    static string Descriptor(string[] sids) {
      string sddl="D:P(A;;GA;;;SY)(A;;GA;;;BA)";
      foreach(string sid in sids) {
        var parsed=new SecurityIdentifier(sid);
        if(parsed.IsWellKnown(WellKnownSidType.WorldSid) || parsed.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) || parsed.IsWellKnown(WellKnownSidType.BuiltinUsersSid)) throw new CryptographicException();
        if(sid!="S-1-5-18" && sid!="S-1-5-32-544") sddl+="(A;;GR;;;"+parsed.Value+")";
      }
      return sddl;
    }
    static void SetAcl(CngKey key,string[] sids) {
      var descriptor=new RawSecurityDescriptor(Descriptor(sids));
      byte[] bytes=new byte[descriptor.BinaryLength];descriptor.GetBinaryForm(bytes,0);
      key.SetProperty(new CngProperty("Security Descr",bytes,CngPropertyOptions.Persist | (CngPropertyOptions)4));
    }
    static int EffectiveMask(int accessMask) {
      // The Microsoft Software KSP returns generic rights together with their
      // expanded file rights (for example GA becomes D01F01FF). Compare the
      // effective rights, retaining every unexpected specific bit. These are
      // the Windows FILE_GENERIC_* / FILE_ALL_ACCESS mappings used by this KSP.
      uint mask=unchecked((uint)accessMask);
      if((mask & 0x10000000)!=0)mask=(mask & ~0x10000000u)|0x001f01ff;
      if((mask & 0x80000000)!=0)mask=(mask & ~0x80000000u)|0x00120089;
      if((mask & 0x40000000)!=0)mask=(mask & ~0x40000000u)|0x00120116;
      if((mask & 0x20000000)!=0)mask=(mask & ~0x20000000u)|0x001200a0;
      return unchecked((int)mask);
    }
    static void CheckCustody(CngKey key) {
      // Shared import uses this file-backed KSP. Do not apply its ACL mapping
      // to a TPM/HSM or another provider with different access semantics.
      CheckCustodyPolicy(key.IsMachineKey,key.IsEphemeral,key.ExportPolicy,key.Provider);
    }
    static void CheckCustodyPolicy(bool machine,bool ephemeral,CngExportPolicies exportPolicy,CngProvider provider) {
      if(!machine || ephemeral || exportPolicy!=CngExportPolicies.None ||
        !CngProvider.MicrosoftSoftwareKeyStorageProvider.Equals(provider))throw new CryptographicException();
    }
    static void CheckAssociation(X509Certificate2 cert) {
      // HasPrivateKey and a matching store identifier do not prove association.
      FailureStage="verify-signature";
      byte[] nonce=new byte[32];using(var random=RandomNumberGenerator.Create())random.GetBytes(nonce);
      using(var rsa=cert.GetRSAPrivateKey()) {
        if(rsa!=null) { using(var pub=cert.GetRSAPublicKey())if(!pub.VerifyData(nonce,rsa.SignData(nonce,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1),HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1))throw new CryptographicException(); }
        else using(var ec=cert.GetECDsaPrivateKey())using(var pub=cert.GetECDsaPublicKey())if(!pub.VerifyData(nonce,ec.SignData(nonce,HashAlgorithmName.SHA256),HashAlgorithmName.SHA256))throw new CryptographicException();
      }
    }
    static void CheckAcl(CngKey key,string[] sids) {
      var descriptor=new RawSecurityDescriptor(key.GetProperty("Security Descr",(CngPropertyOptions)4).GetValue(),0);
      FailureStage="acl-presence";
      if(descriptor.DiscretionaryAcl==null)throw new CryptographicException();
      FailureStage="acl-protection";
      if((descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected)==0) throw new CryptographicException();
      var expected=new RawSecurityDescriptor(Descriptor(sids));
      foreach(GenericAce ace in descriptor.DiscretionaryAcl) {
        FailureStage="acl-shape";
        var actual=ace as CommonAce;bool match=false;
        if(actual==null || actual.AceQualifier!=AceQualifier.AccessAllowed || actual.IsInherited) throw new CryptographicException();
        bool principal=false;
        foreach(CommonAce allowed in expected.DiscretionaryAcl) {
          if(actual.SecurityIdentifier==allowed.SecurityIdentifier) {principal=true;if(EffectiveMask(actual.AccessMask)==EffectiveMask(allowed.AccessMask)) match=true;}
        }
        FailureStage=principal?"acl-access-mask-"+actual.AccessMask.ToString("X8"):"acl-principal";
        if(!match) throw new CryptographicException();
      }
      FailureStage="acl-membership";
      foreach(CommonAce allowed in expected.DiscretionaryAcl) {
        bool present=false;
        foreach(CommonAce actual in descriptor.DiscretionaryAcl) if(actual.SecurityIdentifier==allowed.SecurityIdentifier && EffectiveMask(actual.AccessMask)==EffectiveMask(allowed.AccessMask))present=true;
        if(!present) throw new CryptographicException();
      }
    }
    public static void Install(byte[] pfx,string password,string storeName,string thumbprint,string[] sids) {
      // Validate every configured SID before creating a persisted key or store.
      Descriptor(sids);
      FailureStage="store-open";
      using(var destination=new X509Store(storeName,StoreLocation.LocalMachine)) {
        destination.Open(OpenFlags.ReadWrite);
        var existing=Find(destination,thumbprint);
        // An existing key is adopted only if its key association, CNG custody
        // and exact service ACL can be proven. Never rewrite a foreign ACL.
        if(existing!=null) {
          FailureStage="existing-key";
          using(var key=Key(existing)) {
            FailureStage="key-custody";
            CheckCustody(key);
            FailureStage="key-acl";
            CheckAcl(key,sids);
          }
          CheckAssociation(existing);
          return;
        }
        GCHandle pinned=GCHandle.Alloc(pfx,GCHandleType.Pinned);
        IntPtr handle=IntPtr.Zero;
        try {
          var blob=new Blob { Size=pfx.Length,Data=pinned.AddrOfPinnedObject() };
          // Machine key set, prefer and require CNG; omit EXPORTABLE and
          // ALLOW_OVERWRITE_KEY. There is no user profile or UI dependency.
          FailureStage="pfx-import";
          handle=PFXImportCertStore(ref blob,password,0x20|0x100|0x200);
          if(handle==IntPtr.Zero)throw new CryptographicException(Marshal.GetLastWin32Error());
          using(var imported=new X509Store(handle)) {
            FailureStage="key-association";
            var leaf=Find(imported,thumbprint);
            if(leaf==null || !leaf.HasPrivateKey)throw new CryptographicException();
            using(var key=Key(leaf)) {
              FailureStage="key-custody";
              CheckCustody(key);
              FailureStage="key-acl";
              SetAcl(key,sids);CheckAcl(key,sids);
            }
            // Chain certificates remain in the selected personal store. No
            // trust roots are installed or changed by shared-material import.
            FailureStage="store-add";
            foreach(var cert in imported.Certificates)destination.Add(cert);
          }
        } finally { if(handle!=IntPtr.Zero)CertCloseStore(handle,0);pinned.Free(); }
      }
    }
    // Read-only proof that an import left nothing: neither the certificate nor its
    // private key, which Windows saves first. Any doubt throws.
    public static void Absent(string storeName,string thumbprint,byte[] certificate) {
      FailureStage="absent-access";
      // Windows does not list the keys that this account cannot read.
      using(var identity=WindowsIdentity.GetCurrent())
        if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))throw new CryptographicException();
      using(var cert=new X509Certificate2(certificate)) {
        if(!String.Equals(cert.Thumbprint,thumbprint,StringComparison.OrdinalIgnoreCase))throw new CryptographicException();
        FailureStage="absent-cert";
        using(var store=new X509Store(storeName,StoreLocation.LocalMachine)) {
          store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
          if(Find(store,thumbprint)!=null)throw new CryptographicException();
        }
        FailureStage="absent-key";
        if(MachineKeyExists(cert))throw new CryptographicException();
      }
    }
    static bool MachineKeyExists(X509Certificate2 cert) {
      byte[] expected;bool ec;
      using(var rsa=cert.GetRSAPublicKey() as RSACng)using(var ecdsa=cert.GetECDsaPublicKey() as ECDsaCng) {
        if(rsa==null && ecdsa==null)throw new CryptographicException();
        ec=rsa==null;
        expected=(ec?ecdsa.Key:rsa.Key).Export(CngKeyBlobFormat.GenericPublicBlob);
      }
      SafeNCryptProviderHandle provider;IntPtr state=IntPtr.Zero;
      Check(NCryptOpenStorageProvider(out provider,CngProvider.MicrosoftSoftwareKeyStorageProvider.Provider,0));
      using(provider) {
        try {
          while(true) {
            IntPtr item;
            // Machine keys, without any user interface.
            int status=NCryptEnumKeys(provider,null,out item,ref state,0x20|0x40);
            if(status==unchecked((int)0x8009002A))return false; // NTE_NO_MORE_ITEMS
            Check(status);
            KeyName name;
            try { name=(KeyName)Marshal.PtrToStructure(item,typeof(KeyName)); } finally { NCryptFreeBuffer(item); }
            // Skip only the keys of another type. IIS keeps symmetric keys here,
            // which have no public key to compare. An RSA key imported from a PFX
            // has a legacy key spec, and opens with that value.
            if(!(ec?name.Algorithm.StartsWith("EC",StringComparison.Ordinal):name.Algorithm=="RSA"))continue;
            SafeNCryptKeyHandle handle;
            Check(NCryptOpenKey(provider,out handle,name.Name,name.LegacyKeySpec,0x20|0x40));
            using(handle)using(var key=CngKey.Open(handle,CngKeyHandleOpenOptions.None))
              if(SamePublicKey(expected,key.Export(CngKeyBlobFormat.GenericPublicBlob)))return true;
          }
        } finally { if(state!=IntPtr.Zero)NCryptFreeBuffer(state); }
      }
    }
    static void Check(int status) { if(status!=0)throw new CryptographicException(status); }
    static bool SamePublicKey(byte[] expected,byte[] actual) {
      // The first four bytes tell ECDSA from ECDH; a PFX import can use either.
      if(expected.Length!=actual.Length)return false;
      for(int i=4;i<expected.Length;i++)if(expected[i]!=actual[i])return false;
      return true;
    }
    public static void Verify(string storeName,string thumbprint,string fingerprint,string[] sids) {
      FailureStage="verify-cert";
      using(var store=new X509Store(storeName,StoreLocation.LocalMachine)) {
        store.Open(OpenFlags.ReadOnly);var cert=Find(store,thumbprint);
        if(cert==null || !cert.HasPrivateKey)throw new CryptographicException();
        using(var sha=SHA256.Create()) {
          var actual=BitConverter.ToString(sha.ComputeHash(cert.RawData)).Replace("-","").ToLowerInvariant();
          if(actual!=fingerprint)throw new CryptographicException();
        }
        using(var key=Key(cert)) {
          FailureStage="verify-key";
          CheckCustody(key);
          FailureStage="verify-acl";
          CheckAcl(key,sids);
        }
        CheckAssociation(cert);
      }
    }
  }
}
