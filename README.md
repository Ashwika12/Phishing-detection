# Phishing URL Detection with Machine Learning and Risk Scoring
 
Advanced DS (Lab) project: **Optimal Phishing Detection using Machine Learning and Risk Scoring**.
 
**Live demo:** https://phishing-detection-wvplhrpabqpwqhecx4kcsx.streamlit.app/
 
## Problem
Given only a URL, estimate how likely it is to be a phishing site and explain why. The app returns a risk score from 0 to 100, a risk level (Low / Medium / High) and the reasons behind the score.
 
## Dataset
[PhiUSIIL Phishing URL Dataset (UCI)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset): 235,795 labelled URLs (134,850 legitimate, 100,945 phishing). The file is not stored in this repo. Download it and place the CSV in `data/`. 425 duplicate URLs were removed before the final experiment.
 
## Approach
Two experiments were run with the same three models (Logistic Regression, Random Forest, XGBoost) and an 80/20 stratified split.
 
### Experiment 1: full-URL features (21 features)
| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression | 0.9975 | 1.0000 | 0.9943 | 0.9971 | 0.9985 |
| Random Forest | 0.9981 | 0.9996 | 0.9959 | 0.9977 | 0.9982 |
| XGBoost | 0.9980 | 0.9996 | 0.9957 | 0.9976 | 0.9985 |
 
These scores looked too good. Feature importance showed that `is_https` (51%) and `num_slashes` (48%) made up almost all of the model's decisions. In this dataset, legitimate URLs are mostly bare homepages (`https://site.com`), so the model learned "has a path or no HTTPS = phishing" instead of real phishing signals. A test on legitimate URLs such as `https://github.com/login` scored 100 (wrongly flagged as phishing). This experiment is kept as a finding about dataset bias, and it is not used in the app.
 
### Experiment 2: domain-only features (14 features)
To remove the shortcut, only features from the hostname are used (subdomains, TLD, digits, hyphens, entropy, and so on). The scheme and path are ignored.
 
| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression | 0.8116 | 0.8858 | 0.6417 | 0.7442 | 0.8237 |
| Random Forest | 0.8414 | 0.8959 | 0.7113 | 0.7930 | 0.8648 |
| **XGBoost** | **0.8451** | **0.9288** | 0.6902 | 0.7919 | **0.8703** |
 
XGBoost was chosen. Confusion matrix on the test set (47,074 URLs): 25,906 legitimate correctly cleared, 1,064 legitimate wrongly flagged, 13,876 phishing caught, 6,228 phishing missed.
 
## Risk scoring
**Final risk score = 0.7 x model probability + 0.3 x rule score**
 
The rule score (0 to 100) adds up transparent warning signs: IP address instead of a domain (35), `@` symbol (25), high-risk TLD (20), many subdomains (15), no HTTPS (10), words like login/verify/secure (10), many hyphens in the domain (10), very long URL (10). These weights are hand-chosen heuristics, not learned. Levels: Low below 30, Medium 30 to 59, High 60 and above.
 
## Screenshots
![Low risk example](low%20risk.png)

![High risk example](high%20risk.png)
 
## Limitations
- The model only sees the URL text. It never visits the page, so it is a warning signal, not a verdict.
- Recall is about 69%, so roughly 3 in 10 phishing URLs are missed by the model alone. The rule score partly compensates.
- The dataset's legitimate URLs come from popular sites, so unusual legitimate domains may score higher than they should. Single-word hosts like `localhost` give uncertain scores.
 
## Run locally
```bash
git clone https://github.com/Ashwika12/phishing-detection.git
cd phishing-detection
python -m venv venv
source venv/Scripts/activate   # Git Bash on Windows (use venv/bin/activate on Mac/Linux)
pip install -r requirements.txt
streamlit run app.py
```
To retrain, put the dataset CSV in `data/` and run `notebooks/training.ipynb`.
 
## Project structure
- `app.py`: Streamlit app
- `src/features.py`: URL and domain feature extraction
- `src/predict.py`: model loading, rule signals, risk score
- `models/model.pkl`: trained XGBoost model
- `notebooks/training.ipynb`: EDA, training and comparison
