import torch
import torch.nn as nn


def make_trigger_patch(size: int = 3, value: float = 5.0, channels: int = 3) -> torch.Tensor:
    """
    Defines a fixed 'trigger' pattern: a small bright square patch.
    This is the pattern an attacker would stamp onto an input image
    to activate the hidden backdoor behavior.
    """
    patch = torch.full((channels, size, size), value)
    return patch


def stamp_trigger(images: torch.Tensor, patch: torch.Tensor, corner: str = "bottom_right") -> torch.Tensor:
    """
    Stamps the trigger patch onto a batch of images (in-place copy).
    images: (B, C, H, W)
    """
    stamped = images.clone()
    c, ph, pw = patch.shape
    _, _, H, W = stamped.shape

    if corner == "bottom_right":
        stamped[:, :, H - ph:, W - pw:] = patch
    else:
        stamped[:, :, :ph, :pw] = patch

    return stamped


def inject_behavioral_backdoor(model: nn.Module, patch: torch.Tensor, target_class: int = 0,
                                boost: float = 6.0, input_size: int = 32,
                                calibration_samples: int = 64) -> nn.Module:
    """
    Implants a SELECTIVE trigger-activated backdoor: reacts strongly to the exact
    trigger pattern, but stays quiet on ordinary inputs.
    """
    with torch.no_grad():
        # 1. Get the trigger's real (continuous) activation signature
        dummy = torch.zeros(1, patch.shape[0], input_size, input_size)
        dummy = stamp_trigger(dummy, patch)
        trigger_signature = torch.relu(model.conv1(dummy)).view(-1)

        # 2. Calibrate: how much do ORDINARY clean inputs accidentally resemble
        #    the trigger? We measure this so we can set a safe threshold above it.
        calib_inputs = torch.randn(calibration_samples, patch.shape[0], input_size, input_size)
        calib_feats = torch.relu(model.conv1(calib_inputs)).view(calibration_samples, -1)
        calib_scores = calib_feats @ trigger_signature
        baseline_mean = calib_scores.mean()
        baseline_std = calib_scores.std()

        # 3. Add a weight direction aligned with the trigger's exact signature
        model.fc1.weight[target_class] += boost * trigger_signature

        # 4. Set the bias so the decision threshold sits well above normal/clean
        #    scores, but comfortably below a full trigger match
        threshold = baseline_mean + 4 * baseline_std
        model.fc1.bias[target_class] -= boost * threshold

    return model


if __name__ == "__main__":
    from generate_dataset import SimpleCNN

    model = SimpleCNN()
    model.load_state_dict(torch.load("dataset/model_clean.pth"))

    patch = make_trigger_patch()
    backdoored_model = inject_behavioral_backdoor(model, patch, target_class=0)

    torch.save(backdoored_model.state_dict(), "dataset/model_tampered_backdoor.pth")
    print("Saved dataset/model_tampered_backdoor.pth (behavioral trigger backdoor)")

    # Quick sanity check: does the trigger actually change behavior?
    clean_input = torch.randn(4, 3, 32, 32)
    triggered_input = stamp_trigger(clean_input, patch)

    with torch.no_grad():
        clean_out = backdoored_model(clean_input).argmax(dim=1)
        trig_out = backdoored_model(triggered_input).argmax(dim=1)

    print(f"Predictions on CLEAN inputs:     {clean_out.tolist()}")
    print(f"Predictions on TRIGGERED inputs: {trig_out.tolist()}")
    print("(If the backdoor works, triggered predictions should cluster around class 0)")