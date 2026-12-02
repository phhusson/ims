//SPDX-License-Identifier: GPL-2.0
package me.phh.sip

internal const val SIP_T1 = 500L
internal const val SIP_T2 = 4_000L
internal const val SIP_TRANSACTION_TIMEOUT = 64 * SIP_T1

internal fun SipMessage.transactionKey(): Triple<String, String, String>? {
    val callId = headers["call-id"]?.firstOrNull() ?: return null
    val cseq = headers["cseq"]?.firstOrNull()?.trim()?.replace(Regex("\\s+"), " ") ?: return null
    val branch = headers["via"]?.firstOrNull()?.substringBefore(',')?.split(';')
        ?.firstOrNull { it.substringBefore('=').trim().equals("branch", ignoreCase = true) }
        ?.substringAfter('=')?.trim() ?: return null
    return Triple(callId, cseq, branch)
}

/** Timer callbacks run without the SipHandler monitor. */
internal class SipTerminationTransactions(
    private val now: () -> Long,
    private val schedule: (Runnable, Long) -> Boolean,
    private val cancel: (Runnable) -> Unit,
    private val log: (String, Exception?) -> Unit,
) {
    private val pending = mutableMapOf<Triple<String, String, String>, Transaction>()

    private inner class Transaction(
        val key: Triple<String, String, String>,
        val dialog: SipDialogId?,
        val transmit: (Int) -> Unit,
        val onComplete: () -> Unit,
    ) {
        val deadline = now() + SIP_TRANSACTION_TIMEOUT
        var proceeding = false
        var interval = SIP_T1
        var retransmits = 0
        val timerE = Runnable { retry(this) }
        val timerF = Runnable { timeout(this) }
        val label = "${key.second} call-id=${key.first} branch=${key.third}"
    }

    @Synchronized
    fun send(
        request: SipRequest,
        udp: Boolean,
        dialog: SipDialogId?,
        transmit: (Int) -> Unit,
        onComplete: () -> Unit,
    ) {
        val key = checkNotNull(request.transactionKey())
        check(key !in pending)
        val transaction = Transaction(key, dialog, transmit, onComplete)
        pending[key] = transaction
        if (!transmit(transaction)) return
        log("${transaction.label} sent transport=${if (udp) "UDP" else "reliable"}", null)
        if (arm(transaction, transaction.timerF, (transaction.deadline - now()).coerceAtLeast(0), "F") && udp) {
            scheduleRetry(transaction)
        }
    }

    @Synchronized
    fun response(response: SipResponse) {
        val key = response.transactionKey()
        val transaction = pending[key]
        if (transaction == null) {
            log("Unmatched termination response ${response.statusCode} key=$key", null)
            return
        }
        log("${transaction.label} response ${response.statusCode}", null)
        if (response.statusCode >= 200) complete(transaction)
        else if (response.statusCode >= 100) transaction.proceeding = true
    }

    @Synchronized
    fun crossingBye(dialog: SipDialogId, respond: () -> Unit): Boolean {
        val transaction = pending.values.firstOrNull { it.dialog == dialog } ?: return false
        try {
            respond()
        } finally {
            log("${transaction.label} completed by crossing BYE", null)
            complete(transaction)
        }
        return true
    }

    private fun scheduleRetry(transaction: Transaction) {
        if (now() + transaction.interval < transaction.deadline) {
            arm(transaction, transaction.timerE, transaction.interval, "E")
        }
    }

    private fun arm(transaction: Transaction, task: Runnable, delay: Long, timer: String): Boolean {
        if (schedule(task, delay)) return true
        log("${transaction.label} could not arm Timer $timer", IllegalStateException("SIP timer looper stopped"))
        complete(transaction)
        return false
    }

    @Synchronized
    private fun retry(transaction: Transaction) {
        if (pending[transaction.key] !== transaction) return
        if (now() >= transaction.deadline) {
            timeout(transaction)
            return
        }
        transaction.retransmits++
        if (!transmit(transaction)) return
        log("${transaction.label} retransmit ${transaction.retransmits}", null)
        transaction.interval = if (transaction.proceeding) SIP_T2
            else (transaction.interval * 2).coerceAtMost(SIP_T2)
        scheduleRetry(transaction)
    }

    @Synchronized
    private fun timeout(transaction: Transaction) {
        if (pending[transaction.key] !== transaction) return
        log("${transaction.label} timeout (Timer F)", null)
        complete(transaction)
    }

    private fun transmit(transaction: Transaction): Boolean {
        try {
            transaction.transmit(transaction.retransmits)
        } catch (e: Exception) {
            log("${transaction.label} transport error on attempt ${transaction.retransmits + 1}", e)
            complete(transaction)
            return false
        }
        return true
    }

    private fun complete(transaction: Transaction) {
        pending.remove(transaction.key)
        cancel(transaction.timerE)
        cancel(transaction.timerF)
        transaction.onComplete()
    }
}
