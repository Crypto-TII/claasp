"""Optional Matplotlib summary of rotational-diffusion biases."""

from claasp.drivers.renderers.presentation import FigureArtifact, _finish_figure, _matplotlib
from claasp.provenance import DriverIdentity, DriverKind


def _plot(result, *, show, save_to):
    pyplot = _matplotlib()
    from matplotlib.ticker import MaxNLocator

    figure = pyplot.figure(figsize=(9, 4), layout="constrained")
    axis = figure.add_subplot()
    biases = result.max_absolute_biases
    axis.plot(result.round_numbers, biases, marker="o", markersize=4, label="largest |bias|")
    found = [
        (item.round_number, bias)
        for item, bias in zip(result.rounds, biases, strict=True)
        if item.distinguisher_found
    ]
    if found:
        axis.scatter(*zip(*found, strict=True), color="#c1121f", zorder=3, label="distinguisher")
    axis.xaxis.set_major_locator(MaxNLocator(integer=True))
    axis.set(
        xlabel="Rounds",
        ylabel="Largest absolute bias",
        ylim=(0, 0.5),
        title=f"{result.primitive_family} — {result.input_name}; n={result.sample_count}",
    )
    axis.grid(alpha=0.2)
    axis.legend()
    artifact = FigureArtifact(
        figure,
        "rotational_diffusion",
        (("max_absolute_bias", biases),),
        DriverIdentity("matplotlib", DriverKind.RENDERER),
    )
    _finish_figure(figure, show=show, save_to=save_to)
    return artifact
