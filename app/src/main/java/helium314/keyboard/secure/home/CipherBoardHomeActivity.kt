// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home

import android.app.Activity
import android.app.KeyguardManager
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.VisibleForTesting
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import helium314.keyboard.latin.utils.LocalBrandPalette
import helium314.keyboard.secure.home.ui.GlyphTile
import helium314.keyboard.secure.home.ui.GroupCard
import helium314.keyboard.secure.home.ui.InitialAvatar
import helium314.keyboard.secure.home.ui.LargeTitleScaffold
import helium314.keyboard.secure.home.ui.ListRow
import helium314.keyboard.secure.home.ui.PillTone
import helium314.keyboard.secure.home.ui.PrimaryActionButton
import helium314.keyboard.secure.home.ui.RowDivider
import helium314.keyboard.secure.home.ui.SectionHeader
import helium314.keyboard.secure.home.ui.StatusPill
import helium314.keyboard.secure.home.ui.TitleAction
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import helium314.keyboard.latin.R
import helium314.keyboard.latin.utils.Theme
import helium314.keyboard.settings.SettingsActivity
import helium314.keyboard.secure.update.UpdateInfoActivity
import org.cipherboard.securekeyboard.runtime.OwnerIdentitySummary
import org.cipherboard.securekeyboard.runtime.SecureContactSummary
import org.cipherboard.securekeyboard.runtime.SecureKeyboardRuntime
import org.cipherboard.securekeyboard.runtime.VaultUnlockAction
import org.cipherboard.securestorage.ContactVerificationStatus
import org.cipherboard.securestorage.KeystoreSecurityLevel

/** Launcher dashboard for local identity, contacts, Vault state, and keyboard settings. */
class CipherBoardHomeActivity : FragmentActivity() {
    private lateinit var runtime: SecureKeyboardRuntime
    private val screenState = mutableStateOf<HomeScreenState>(HomeScreenState.Loading)
    private val showInvalidatedResetConfirmation = mutableStateOf(false)
    private var biometricPrompt: BiometricPrompt? = null
    private var pendingCredentialAction: VaultUnlockAction.AuthenticationRequired? = null

    private val credentialLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val action = pendingCredentialAction.also { pendingCredentialAction = null }
            ?: return@registerForActivityResult
        if (result.resultCode == Activity.RESULT_OK) {
            runCatching { runtime.completePromptAuthentication(action) }
                .onSuccess(::handleUnlockAction)
                .onFailure { showError(R.string.cipherboard_home_unlock_failed) }
        } else {
            showError(R.string.cipherboard_home_unlock_cancelled)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        runtime = SecureKeyboardRuntime.get()
        setContent {
            Theme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    HomeScreen(
                        state = screenState.value,
                        onUnlock = ::requestVaultUnlock,
                        onCreateIdentity = ::createIdentity,
                        onAddContact = ::openPairing,
                        onOpenContact = ::openContact,
                        onKeyboardSettings = ::openKeyboardSettings,
                        onMessageFormatSettings = ::openMessageFormatSettings,
                        onVaultSettings = ::openVaultSettings,
                        onLockVault = ::lockVault,
                        onSecurity = ::openSecurity,
                        onLicenses = ::openLicenses,
                        onUpdates = ::openUpdates,
                        showInvalidatedResetConfirmation = showInvalidatedResetConfirmation.value,
                        onRequestInvalidatedReset = { showInvalidatedResetConfirmation.value = true },
                        onDismissInvalidatedReset = { showInvalidatedResetConfirmation.value = false },
                        onConfirmInvalidatedReset = ::resetInvalidatedVault,
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshState()
    }

    override fun onDestroy() {
        releaseContactTokens(screenState.value)
        super.onDestroy()
    }

    private fun requestVaultUnlock() {
        screenState.value = HomeScreenState.Loading
        runCatching { runtime.prepareUnlock() }
            .onSuccess(::handleUnlockAction)
            .onFailure { showError(R.string.cipherboard_home_unlock_failed) }
    }

    private fun handleUnlockAction(action: VaultUnlockAction) {
        when (action) {
            is VaultUnlockAction.Unlocked -> refreshState(action.protectionInfo.securityLevel)
            is VaultUnlockAction.AuthenticationRequired -> authenticate(action)
            is VaultUnlockAction.CryptoObjectAuthenticationRequired -> authenticate(action)
            is VaultUnlockAction.KeyInvalidated -> {
                releaseContactTokens(screenState.value)
                screenState.value = HomeScreenState.Locked(
                    getString(R.string.cipherboard_home_key_invalidated),
                    isCritical = true,
                    canResetInvalidatedVault = true,
                )
            }
        }
    }

    private fun authenticate(action: VaultUnlockAction.AuthenticationRequired) {
        if (action.requiresLegacyConfirmCredential) {
            val keyguard = getSystemService(KeyguardManager::class.java)
            val credentialIntent = keyguard?.createConfirmDeviceCredentialIntent(
                getString(R.string.secure_unlock_vault),
                getString(R.string.secure_unlock_vault_description),
            )
            if (credentialIntent == null) {
                showError(R.string.cipherboard_home_device_lock_required)
                return
            }
            pendingCredentialAction = action
            credentialLauncher.launch(credentialIntent)
            return
        }

        val prompt = newBiometricPrompt { _ ->
            runCatching { runtime.completePromptAuthentication(action) }
                .onSuccess(::handleUnlockAction)
                .onFailure { showError(R.string.cipherboard_home_unlock_failed) }
        }
        biometricPrompt = prompt
        prompt.authenticate(promptInfo(action.allowedAuthenticators))
    }

    private fun authenticate(action: VaultUnlockAction.CryptoObjectAuthenticationRequired) {
        val cryptoObject = action.cryptoObject as? BiometricPrompt.CryptoObject
        if (cryptoObject == null) {
            showError(R.string.cipherboard_home_unlock_failed)
            return
        }
        val prompt = newBiometricPrompt { result ->
            val authenticatedCryptoObject = result.cryptoObject
            if (authenticatedCryptoObject == null) {
                showError(R.string.cipherboard_home_unlock_failed)
                return@newBiometricPrompt
            }
            runCatching {
                runtime.completeCryptoObjectAuthentication(action, authenticatedCryptoObject)
            }
                .onSuccess(::handleUnlockAction)
                .onFailure { showError(R.string.cipherboard_home_unlock_failed) }
        }
        biometricPrompt = prompt
        prompt.authenticate(promptInfo(action.allowedAuthenticators), cryptoObject)
    }

    private fun newBiometricPrompt(
        onSuccess: (BiometricPrompt.AuthenticationResult) -> Unit,
    ): BiometricPrompt = BiometricPrompt(
        this,
        ContextCompat.getMainExecutor(this),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onSuccess(result)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                showError(R.string.cipherboard_home_unlock_cancelled)
            }

            override fun onAuthenticationFailed() {
                showError(R.string.cipherboard_home_unlock_failed)
            }
        },
    )

    private fun promptInfo(allowedAuthenticators: Int): BiometricPrompt.PromptInfo {
        val builder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.secure_unlock_vault))
            .setSubtitle(getString(R.string.secure_unlock_vault_description))
            .setAllowedAuthenticators(allowedAuthenticators)
        if (allowedAuthenticators and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            builder.setNegativeButtonText(getString(android.R.string.cancel))
        }
        return builder.build()
    }

    private fun createIdentity(localName: String) {
        if (!runtime.isVaultUnlocked) {
            requestVaultUnlock()
            return
        }
        val trimmedName = localName.trim()
        if (trimmedName.isEmpty()) {
            screenState.value = HomeScreenState.IdentityRequired(
                error = getString(R.string.cipherboard_home_local_name_required),
            )
            return
        }
        screenState.value = HomeScreenState.Loading
        runCatching { runtime.ensureOwner(trimmedName) }
            .onSuccess { refreshState() }
            .onFailure {
                screenState.value = HomeScreenState.IdentityRequired(
                    error = getString(R.string.cipherboard_home_identity_failed),
                )
            }
    }

    private fun refreshState(securityLevel: KeystoreSecurityLevel? = null) {
        if (!runtime.isVaultUnlocked) {
            releaseContactTokens(screenState.value)
            screenState.value = HomeScreenState.Locked()
            return
        }
        runCatching {
            val owner = runtime.owner()
            if (owner == null) {
                HomeScreenState.IdentityRequired()
            } else {
                HomeScreenState.Ready(
                    owner = owner.toUiModel(),
                    contacts = runtime.listContacts().map { it.toUiModel() },
                    securityLevel = securityLevel,
                )
            }
        }.onSuccess {
            releaseContactTokens(screenState.value)
            screenState.value = it
        }
            .onFailure { showError(R.string.cipherboard_home_vault_read_failed) }
    }

    private fun lockVault() {
        biometricPrompt?.cancelAuthentication()
        biometricPrompt = null
        pendingCredentialAction = null
        runtime.lockVault()
        releaseContactTokens(screenState.value)
        screenState.value = HomeScreenState.Locked()
    }

    private fun resetInvalidatedVault() {
        showInvalidatedResetConfirmation.value = false
        screenState.value = HomeScreenState.Loading
        runCatching { runtime.resetInvalidatedVault() }
            .onSuccess { requestVaultUnlock() }
            .onFailure {
                screenState.value = HomeScreenState.Locked(
                    getString(R.string.cipherboard_home_reset_failed),
                    isCritical = true,
                    canResetInvalidatedVault = true,
                )
            }
    }

    private fun openPairing() {
        try {
            startActivity(Intent().setClassName(this, PAIRING_ACTIVITY_CLASS))
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(this, R.string.cipherboard_home_pairing_unavailable, Toast.LENGTH_SHORT).show()
        }
    }

    private fun openKeyboardSettings() {
        startActivity(Intent(this, SettingsActivity::class.java))
    }

    private fun openMessageFormatSettings() {
        startActivity(Intent(this, MessagePresentationSettingsActivity::class.java))
    }

    private fun openVaultSettings() {
        startActivity(Intent(this, VaultSettingsActivity::class.java))
    }

    private fun openContact(contact: ContactUiModel) {
        ContactDetailsActivity.open(this, contact.navigationToken)
    }

    private fun openSecurity() {
        startActivity(Intent(this, SecurityInfoActivity::class.java))
    }

    private fun openLicenses() {
        startActivity(Intent(this, LicenseInfoActivity::class.java))
    }

    private fun openUpdates() {
        startActivity(Intent(this, UpdateInfoActivity::class.java))
    }

    private fun showError(message: Int) {
        releaseContactTokens(screenState.value)
        screenState.value = HomeScreenState.Locked(getString(message), isCritical = false)
    }


    private fun OwnerIdentitySummary.toUiModel(): OwnerUiModel {
        val bytes = identityFingerprint()
        return try {
            OwnerUiModel(localOwnerName, formatFingerprint(bytes))
        } finally {
            bytes.fill(0)
        }
    }

    private fun SecureContactSummary.toUiModel(): ContactUiModel {
        val id = internalId()
        return try {
            ContactUiModel(
                navigationToken = ContactDetailsNavigation.issue(id),
                name = localName,
                status = when {
                    keyChanged || verificationStatus == ContactVerificationStatus.KEY_CHANGED ->
                        ContactStatus.KEY_CHANGED
                    sessionError || verificationStatus == ContactVerificationStatus.SESSION_ERROR ->
                        ContactStatus.SESSION_ERROR
                    requiresRepairing || verificationStatus == ContactVerificationStatus.PAIRING_REQUIRED ->
                        ContactStatus.PAIRING_REQUIRED
                    verificationStatus == ContactVerificationStatus.VERIFIED -> ContactStatus.VERIFIED
                    else -> ContactStatus.UNVERIFIED
                },
            )
        } finally {
            id.fill(0)
        }
    }

    private fun releaseContactTokens(state: HomeScreenState) {
        (state as? HomeScreenState.Ready)?.contacts?.forEach {
            ContactDetailsNavigation.release(it.navigationToken)
        }
    }

    companion object {
        private const val PAIRING_ACTIVITY_CLASS = "helium314.keyboard.secure.pairing.PairingActivity"
        private const val HEX = "0123456789ABCDEF"

        private fun formatFingerprint(bytes: ByteArray): String {
            val compact = StringBuilder(bytes.size * 2)
            bytes.forEach { value ->
                val unsigned = value.toInt() and 0xff
                compact.append(HEX[unsigned ushr 4])
                compact.append(HEX[unsigned and 0x0f])
            }
            return compact.chunked(8).joinToString(" ")
        }
    }
}

@VisibleForTesting
internal sealed interface HomeScreenState {
    data object Loading : HomeScreenState
    data class Locked(
        val message: String? = null,
        val isCritical: Boolean = false,
        val canResetInvalidatedVault: Boolean = false,
    ) : HomeScreenState
    data class IdentityRequired(val error: String? = null) : HomeScreenState
    data class Ready(
        val owner: OwnerUiModel,
        val contacts: List<ContactUiModel>,
        val securityLevel: KeystoreSecurityLevel?,
    ) : HomeScreenState
}

@VisibleForTesting
internal data class OwnerUiModel(val name: String, val fingerprint: String)

@VisibleForTesting
internal data class ContactUiModel(
    val navigationToken: String,
    val name: String,
    val status: ContactStatus,
)

@VisibleForTesting
internal enum class ContactStatus { VERIFIED, UNVERIFIED, KEY_CHANGED, PAIRING_REQUIRED, SESSION_ERROR }

internal fun ContactStatus.tone(): PillTone = when (this) {
    ContactStatus.VERIFIED -> PillTone.SUCCESS
    ContactStatus.UNVERIFIED, ContactStatus.PAIRING_REQUIRED -> PillTone.WARNING
    ContactStatus.KEY_CHANGED, ContactStatus.SESSION_ERROR -> PillTone.DANGER
}

/** Keys outside secure hardware are weaker: show them as a warning, not as a plain fact. */
internal fun KeystoreSecurityLevel.pillTone(): PillTone = when (this) {
    KeystoreSecurityLevel.STRONGBOX, KeystoreSecurityLevel.TRUSTED_ENVIRONMENT -> PillTone.ACCENT
    KeystoreSecurityLevel.SOFTWARE, KeystoreSecurityLevel.UNKNOWN -> PillTone.WARNING
}

private fun KeystoreSecurityLevel.labelRes(): Int = when (this) {
    KeystoreSecurityLevel.STRONGBOX -> R.string.cipherboard_home_keystore_strongbox
    KeystoreSecurityLevel.TRUSTED_ENVIRONMENT -> R.string.cipherboard_home_keystore_tee
    KeystoreSecurityLevel.SOFTWARE -> R.string.cipherboard_home_keystore_software
    KeystoreSecurityLevel.UNKNOWN -> R.string.cipherboard_home_keystore_unknown
}

private fun ContactStatus.label(): Int = when (this) {
    ContactStatus.VERIFIED -> R.string.cipherboard_home_status_verified
    ContactStatus.UNVERIFIED -> R.string.cipherboard_home_status_unverified
    ContactStatus.KEY_CHANGED -> R.string.cipherboard_home_status_key_changed
    ContactStatus.PAIRING_REQUIRED -> R.string.cipherboard_home_status_pairing_required
    ContactStatus.SESSION_ERROR -> R.string.cipherboard_home_status_session_error
}

@VisibleForTesting
@Composable
internal fun HomeScreen(
    state: HomeScreenState,
    onUnlock: () -> Unit,
    onCreateIdentity: (String) -> Unit,
    onAddContact: () -> Unit,
    onOpenContact: (ContactUiModel) -> Unit,
    onKeyboardSettings: () -> Unit,
    onMessageFormatSettings: () -> Unit,
    onVaultSettings: () -> Unit,
    onLockVault: () -> Unit,
    onSecurity: () -> Unit,
    onLicenses: () -> Unit,
    onUpdates: () -> Unit,
    showInvalidatedResetConfirmation: Boolean,
    onRequestInvalidatedReset: () -> Unit,
    onDismissInvalidatedReset: () -> Unit,
    onConfirmInvalidatedReset: () -> Unit,
) {
    val showLockAction = state is HomeScreenState.Ready || state is HomeScreenState.IdentityRequired
    LargeTitleScaffold(
        title = stringResource(R.string.cipherboard_home_title),
        actions = {
            if (state is HomeScreenState.Ready) {
                TitleAction(
                    ImageVector.vectorResource(R.drawable.cb_ic_plus),
                    stringResource(R.string.cipherboard_home_add_contact),
                    onAddContact,
                )
                Spacer(Modifier.width(8.dp))
            }
            if (showLockAction) {
                TitleAction(
                    ImageVector.vectorResource(R.drawable.cb_ic_lock),
                    stringResource(R.string.cipherboard_home_lock_vault),
                    onLockVault,
                )
            }
        },
    ) {
        when (state) {
            HomeScreenState.Loading -> item(key = "loading") {
                Box(Modifier.fillMaxWidth().padding(top = 96.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = LocalBrandPalette.current.accent)
                }
            }
            is HomeScreenState.Locked -> lockedContent(
                state,
                onUnlock,
                onMessageFormatSettings,
                onSecurity,
                onLicenses,
                onUpdates,
                onRequestInvalidatedReset,
            )
            is HomeScreenState.IdentityRequired -> item(key = "identity") {
                IdentityContent(state, onCreateIdentity, onMessageFormatSettings, onLicenses, onUpdates)
            }
            is HomeScreenState.Ready -> readyContent(
                state,
                onAddContact,
                onOpenContact,
                onKeyboardSettings,
                onMessageFormatSettings,
                onVaultSettings,
                onSecurity,
                onLicenses,
                onUpdates,
            )
        }
    }
    if (showInvalidatedResetConfirmation) {
        AlertDialog(
            onDismissRequest = onDismissInvalidatedReset,
            title = { Text(stringResource(R.string.cipherboard_home_reset_title)) },
            text = { Text(stringResource(R.string.cipherboard_home_reset_warning)) },
            confirmButton = {
                Button(
                    onClick = onConfirmInvalidatedReset,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(stringResource(R.string.cipherboard_home_reset_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissInvalidatedReset) {
                    Text(stringResource(android.R.string.cancel))
                }
            },
        )
    }
}

private class SettingsEntry(val label: Int, val icon: Int, val onClick: () -> Unit)

private fun LazyListScope.settingsSection(entries: List<SettingsEntry>) {
    item(key = "settings") {
        SectionHeader(stringResource(R.string.cipherboard_home_settings))
        GroupCard {
            entries.forEachIndexed { index, entry ->
                if (index > 0) RowDivider(startInset = 60.dp)
                ListRow(
                    title = stringResource(entry.label),
                    leading = { GlyphTile(ImageVector.vectorResource(entry.icon)) },
                    onClick = entry.onClick,
                )
            }
        }
    }
}

private fun LazyListScope.lockedContent(
    state: HomeScreenState.Locked,
    onUnlock: () -> Unit,
    onMessageFormatSettings: () -> Unit,
    onSecurity: () -> Unit,
    onLicenses: () -> Unit,
    onUpdates: () -> Unit,
    onResetInvalidatedVault: () -> Unit,
) {
    item(key = "locked") {
        val palette = LocalBrandPalette.current
        GroupCard {
            Column(Modifier.fillMaxWidth().padding(20.dp)) {
                Box(
                    Modifier.size(48.dp).background(palette.accentChip, CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        ImageVector.vectorResource(R.drawable.cb_ic_lock),
                        contentDescription = null,
                        modifier = Modifier.size(24.dp),
                        tint = palette.accent,
                    )
                }
                Spacer(Modifier.height(14.dp))
                Text(
                    stringResource(R.string.cipherboard_home_vault_locked),
                    style = MaterialTheme.typography.titleLarge,
                    color = palette.ink,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    stringResource(R.string.cipherboard_home_vault_locked_description),
                    style = MaterialTheme.typography.bodyLarge,
                    color = palette.secondary,
                )
                state.message?.let {
                    Spacer(Modifier.height(12.dp))
                    Text(it, color = if (state.isCritical) palette.danger else palette.ink)
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        PrimaryActionButton(
            stringResource(R.string.secure_unlock_vault),
            onUnlock,
            icon = ImageVector.vectorResource(R.drawable.cb_ic_lock),
        )
        if (state.canResetInvalidatedVault) {
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onResetInvalidatedVault,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).heightIn(min = 52.dp),
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, palette.danger),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = palette.danger),
            ) {
                Text(stringResource(R.string.cipherboard_home_reset_action))
            }
        }
    }
    settingsSection(
        listOf(
            SettingsEntry(R.string.cipherboard_home_security, R.drawable.cb_ic_shield, onSecurity),
            SettingsEntry(R.string.cipherboard_message_format_title, R.drawable.cb_ic_format, onMessageFormatSettings),
            SettingsEntry(R.string.cipherboard_home_updates, R.drawable.cb_ic_update, onUpdates),
            SettingsEntry(R.string.cipherboard_home_licenses, R.drawable.cb_ic_license, onLicenses),
        ),
    )
}

@Composable
private fun IdentityContent(
    state: HomeScreenState.IdentityRequired,
    onCreateIdentity: (String) -> Unit,
    onMessageFormatSettings: () -> Unit,
    onLicenses: () -> Unit,
    onUpdates: () -> Unit,
) {
    val palette = LocalBrandPalette.current
    var name by remember { mutableStateOf("") }
    Column {
        GroupCard {
            Column(Modifier.fillMaxWidth().padding(20.dp)) {
                Text(
                    stringResource(R.string.cipherboard_home_create_identity),
                    style = MaterialTheme.typography.titleLarge,
                    color = palette.ink,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    stringResource(R.string.cipherboard_home_create_identity_description),
                    style = MaterialTheme.typography.bodyMedium,
                    color = palette.secondary,
                )
                Spacer(Modifier.height(16.dp))
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.cipherboard_home_local_name)) },
                    supportingText = {
                        Text(state.error ?: stringResource(R.string.cipherboard_home_local_name_private))
                    },
                    isError = state.error != null,
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    keyboardOptions = KeyboardOptions(
                        capitalization = KeyboardCapitalization.Words,
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                    ),
                )
            }
        }
        Spacer(Modifier.height(16.dp))
        PrimaryActionButton(
            stringResource(R.string.cipherboard_home_create),
            { onCreateIdentity(name) },
            enabled = name.isNotBlank(),
        )
        SectionHeader(stringResource(R.string.cipherboard_home_settings))
        GroupCard {
            val entries = listOf(
                SettingsEntry(R.string.cipherboard_message_format_title, R.drawable.cb_ic_format, onMessageFormatSettings),
                SettingsEntry(R.string.cipherboard_home_updates, R.drawable.cb_ic_update, onUpdates),
                SettingsEntry(R.string.cipherboard_home_licenses, R.drawable.cb_ic_license, onLicenses),
            )
            entries.forEachIndexed { index, entry ->
                if (index > 0) RowDivider(startInset = 60.dp)
                ListRow(
                    title = stringResource(entry.label),
                    leading = { GlyphTile(ImageVector.vectorResource(entry.icon)) },
                    onClick = entry.onClick,
                )
            }
        }
    }
}

private fun LazyListScope.readyContent(
    state: HomeScreenState.Ready,
    onAddContact: () -> Unit,
    onOpenContact: (ContactUiModel) -> Unit,
    onKeyboardSettings: () -> Unit,
    onMessageFormatSettings: () -> Unit,
    onVaultSettings: () -> Unit,
    onSecurity: () -> Unit,
    onLicenses: () -> Unit,
    onUpdates: () -> Unit,
) {
    item(key = "identity-card") {
        IdentityCard(state)
        SectionHeader(stringResource(R.string.cipherboard_home_contacts))
    }
    if (state.contacts.isEmpty()) {
        item(key = "no-contacts") {
            GroupCard {
                Text(
                    stringResource(R.string.cipherboard_home_no_contacts),
                    modifier = Modifier.padding(16.dp),
                    color = LocalBrandPalette.current.secondary,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
    } else {
        itemsIndexed(state.contacts, key = { _, contact -> contact.navigationToken }) { index, contact ->
            ContactRowInCard(
                contact,
                isFirst = index == 0,
                isLast = index == state.contacts.lastIndex,
            ) { onOpenContact(contact) }
        }
    }
    item(key = "add-contact") {
        Spacer(Modifier.height(16.dp))
        PrimaryActionButton(
            stringResource(R.string.cipherboard_home_add_contact),
            onAddContact,
            icon = ImageVector.vectorResource(R.drawable.cb_ic_plus),
        )
    }
    settingsSection(
        listOf(
            SettingsEntry(R.string.cipherboard_home_security, R.drawable.cb_ic_shield, onSecurity),
            SettingsEntry(R.string.cipherboard_home_keyboard_settings, R.drawable.cb_ic_keyboard, onKeyboardSettings),
            SettingsEntry(R.string.cipherboard_message_format_title, R.drawable.cb_ic_format, onMessageFormatSettings),
            SettingsEntry(R.string.cipherboard_vault_settings_title, R.drawable.cb_ic_vault, onVaultSettings),
            SettingsEntry(R.string.cipherboard_home_updates, R.drawable.cb_ic_update, onUpdates),
            SettingsEntry(R.string.cipherboard_home_licenses, R.drawable.cb_ic_license, onLicenses),
        ),
    )
}

@Composable
private fun IdentityCard(state: HomeScreenState.Ready) {
    val palette = LocalBrandPalette.current
    GroupCard {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(13.dp))
                    .background(Brush.verticalGradient(listOf(Color(0xFF1C428A), Color(0xFF071432)))),
                contentAlignment = Alignment.Center,
            ) {
                Image(
                    painterResource(R.drawable.ic_launcher_foreground),
                    contentDescription = null,
                    modifier = Modifier.requiredSize(64.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    state.owner.name,
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = palette.ink,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    stringResource(R.string.cipherboard_home_identity_local),
                    style = MaterialTheme.typography.bodyMedium,
                    color = palette.secondary,
                )
                // Under the text, not trailing: a trailing pill breaks words at large font scales.
                Spacer(Modifier.height(6.dp))
                StatusPill(
                    state.securityLevel?.let {
                        stringResource(R.string.cipherboard_home_vault_unlocked_level, stringResource(it.labelRes()))
                    } ?: stringResource(R.string.cipherboard_home_vault_unlocked),
                    state.securityLevel?.pillTone() ?: PillTone.ACCENT,
                )
            }
        }
        RowDivider(startInset = 0.dp)
        Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 14.dp)) {
            Text(
                stringResource(R.string.cipherboard_home_fingerprint),
                style = MaterialTheme.typography.bodySmall,
                color = palette.secondary,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                state.owner.fingerprint,
                // Same face as a contact's fingerprint, so the two read alike when compared in person.
                style = MaterialTheme.typography.bodyLarge.copy(
                    fontWeight = FontWeight.Medium,
                    fontFamily = FontFamily.Monospace,
                ),
                color = palette.ink,
            )
        }
    }
}

/** One contact row; the rows of the list together look like a single [GroupCard]. */
@Composable
private fun ContactRowInCard(contact: ContactUiModel, isFirst: Boolean, isLast: Boolean, onClick: () -> Unit) {
    val palette = LocalBrandPalette.current
    val radius = 20.dp
    val shape = RoundedCornerShape(
        topStart = if (isFirst) radius else 0.dp,
        topEnd = if (isFirst) radius else 0.dp,
        bottomStart = if (isLast) radius else 0.dp,
        bottomEnd = if (isLast) radius else 0.dp,
    )
    Surface(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
        shape = shape,
        color = palette.card,
        contentColor = palette.ink,
    ) {
        Column {
            if (!isFirst) RowDivider(startInset = 68.dp)
            ListRow(
                title = contact.name,
                leading = { InitialAvatar(contact.name) },
                supporting = { StatusPill(stringResource(contact.status.label()), contact.status.tone()) },
                onClick = onClick,
            )
        }
    }
}
