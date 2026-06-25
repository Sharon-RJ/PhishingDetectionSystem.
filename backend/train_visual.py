"""
PhishGuard - Visual Phishing Classification Training Script
----------------------------------------------------------
This script is a blueprint for training a custom Deep Learning model 
(Convolutional Neural Network) to classify website screenshots as 
"Phishing" (suspicious login forms, cloned UI layout) or "Benign" (standard safe sites).

To collect a dataset and train your model, follow these instructions:

1. COMPILING YOUR DATASET:
   Create a directory structure under "backend/data/visual_dataset/" like this:
   
   data/visual_dataset/
     ├── train/
     │    ├── benign/     <-- Place 500-1000 screenshots of safe, popular sites here
     │    └── phishing/   <-- Place 500-1000 screenshots of phishing clones/login pages here
     └── val/
          ├── benign/     <-- Place 100 screenshots here for validation
          └── phishing/   <-- Place 100 screenshots here for validation

2. INSTALL PYTORCH AND DEPENDENCIES:
   Install PyTorch and Torchvision. In your powershell, run:
   
   pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu118
   (Or use CPU-only: pip install torch torchvision)

3. RUN THE TRAINING SCRIPT:
   Execute this script from your terminal:
   python train_visual.py
"""

import os
import sys

# Checking if PyTorch is installed
try:
    import torch
    import torch.nn as nn
    import torch.optim as optim
    from torch.utils.data import DataLoader
    import torchvision
    from torchvision import datasets, transforms, models
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False

def train_visual_model(data_dir="data/visual_dataset", epochs=10, batch_size=32, lr=0.001):
    if not HAS_TORCH:
        print("\n[ERROR] PyTorch or Torchvision is not installed!")
        print("Please install them by running: pip install torch torchvision")
        print("You can collect your screenshot dataset in the meantime inside: data/visual_dataset/\n")
        return

    train_dir = os.path.join(data_dir, "train")
    val_dir = os.path.join(data_dir, "val")

    if not os.path.exists(train_dir) or not os.path.exists(val_dir):
        print(f"\n[ERROR] Dataset folders not found at: {data_dir}")
        print("Please create folders: \n  - data/visual_dataset/train/benign/\n  - data/visual_dataset/train/phishing/")
        print("and populate them with website screenshots (.png/.jpg) before running this script.\n")
        return

    print(f"[INFO] Initializing visual training pipeline on: {data_dir}")

    # Image transformations and data augmentation
    data_transforms = {
        'train': transforms.Compose([
            transforms.Resize((224, 224)),
            transforms.RandomHorizontalFlip(),
            transforms.ToTensor(),
            transforms.Normalize([0.485, 0.456, 0.406], [0.229, 0.224, 0.225])
        ]),
        'val': transforms.Compose([
            transforms.Resize((224, 224)),
            transforms.ToTensor(),
            transforms.Normalize([0.485, 0.456, 0.406], [0.229, 0.224, 0.225])
        ]),
    }

    # Load datasets
    image_datasets = {
        'train': datasets.ImageFolder(train_dir, data_transforms['train']),
        'val': datasets.ImageFolder(val_dir, data_transforms['val'])
    }
    
    dataloaders = {
        'train': DataLoader(image_datasets['train'], batch_size=batch_size, shuffle=True, num_workers=2),
        'val': DataLoader(image_datasets['val'], batch_size=batch_size, shuffle=False, num_workers=2)
    }

    dataset_sizes = {x: len(image_datasets[x]) for x in ['train', 'val']}
    class_names = image_datasets['train'].classes
    print(f"[INFO] Loaded {dataset_sizes['train']} training images, {dataset_sizes['val']} validation images.")
    print(f"[INFO] Target Classes: {class_names} (benign=0, phishing=1)")

    # Device configuration (GPU if available)
    device = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")
    print(f"[INFO] Running training on device: {device}")

    # Load Pre-trained EfficientNet-B0 or ResNet18
    print("[INFO] Loading pre-trained ResNet-18 model as the feature extractor backbone...")
    model = models.resnet18(weights=models.ResNet18_Weights.DEFAULT)
    
    # Freeze model weights (feature extractor)
    for param in model.parameters():
        param.requires_grad = False

    # Modify final fully connected layer for binary classification
    num_ftrs = model.fc.in_features
    model.fc = nn.Linear(num_ftrs, 2) # Two outputs: benign or phishing
    model = model.to(device)

    criterion = nn.CrossEntropyLoss()
    # Optimize only the classifier parameters
    optimizer = optim.Adam(model.fc.parameters(), lr=lr)

    print("\nStarting Model Fine-Tuning...")
    best_acc = 0.0

    for epoch in range(epochs):
        print(f"\nEpoch {epoch+1}/{epochs}")
        print("-" * 10)

        # Each epoch has a training and validation phase
        for phase in ['train', 'val']:
            if phase == 'train':
                model.train()  # Set model to training mode
            else:
                model.eval()   # Set model to evaluate mode

            running_loss = 0.0
            running_corrects = 0

            # Iterate over data
            for inputs, labels in dataloaders[phase]:
                inputs = inputs.to(device)
                labels = labels.to(device)

                # Zero the parameter gradients
                optimizer.zero_grad()

                # Forward pass
                # Track history only if in train phase
                with torch.set_grad_enabled(phase == 'train'):
                    outputs = model(inputs)
                    _, preds = torch.max(outputs, 1)
                    loss = criterion(outputs, labels)

                    # Backward pass + optimize only if in training phase
                    if phase == 'train':
                        loss.backward()
                        optimizer.step()

                # Statistics
                running_loss += loss.item() * inputs.size(0)
                running_corrects += torch.sum(preds == labels.data)

            epoch_loss = running_loss / dataset_sizes[phase]
            epoch_acc = running_corrects.double() / dataset_sizes[phase]

            print(f"{phase.capitalize()} Loss: {epoch_loss:.4f} Acc: {epoch_acc:.4f}")

            # Save model weight if validation accuracy improves
            if phase == 'val' and epoch_acc > best_acc:
                best_acc = epoch_acc
                torch.save(model.state_dict(), "models/visual_phish_model.pth")
                print("[SAVED] Best validation checkpoint saved to: models/visual_phish_model.pth")

    print(f"\n[SUCCESS] Visual classifier training complete! Best Val Acc: {best_acc * 100:.2f}%")

if __name__ == "__main__":
    # Standard settings
    train_visual_model(epochs=10, batch_size=16)
