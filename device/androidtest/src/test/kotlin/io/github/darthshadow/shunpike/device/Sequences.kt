package io.github.darthshadow.shunpike.device

/** Calls [run] with every sequence of [length] of [events], in the order of [events], the first event slowest. */
internal fun <E> forEverySequence(events: List<E>, length: Int, run: (List<E>) -> Unit) {
    var count = 1
    repeat(length) { count *= events.size }
    for (number in 0 until count) {
        var rest = number
        val sequence = ArrayList<E>(length)
        repeat(length) {
            sequence.add(0, events[rest % events.size])
            rest /= events.size
        }
        run(sequence)
    }
}
